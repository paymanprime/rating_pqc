// Command pqr-evidence is the evidence container a supplier runs inside its
// own network, for an endpoint we cannot reach (Stage 4 plan, "Signed-
// handshake evidence"). It answers one of our one-time challenges with a
// handshake the server's own key signs, and uploads the record:
//
//	pqr-evidence tls sftp.example.com:443 -challenge <64 hex> -upload https://<domain>/evidence/v1/records
//	pqr-evidence ssh files.example.com:22 -challenge <32 hex> -upload https://<domain>/evidence/v1/records
//	pqr-evidence tls 10.0.0.5:443 -name sftp.example.com -challenge ... -out record.json
//
// TLS: it sends a ClientHello whose random is the challenge, completes the
// key exchange itself, decrypts the server's flight to its Finished and stops
// before sending its own, so no application data ever exists. SSH: its
// KEXINIT cookie is the challenge; it stops at the server's signed reply. It
// connects to the endpoint and to the upload address, and to nothing else.
// What leaves the network: the handshake bytes (the server's certificate
// chain), and the secrets of a session nobody will use.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/probe/e4tls"
	"github.com/paymanprime/rating_pqc/probe/record"
	"github.com/paymanprime/rating_pqc/probe/sshprobe"
	"github.com/paymanprime/rating_pqc/verify/e4/wire"
)

// Version is set at build time.
var Version = "dev"

const usage = `usage:
  pqr-evidence tls HOST[:PORT] -challenge HEX [-name SERVERNAME] (-upload URL | -out FILE)
  pqr-evidence ssh HOST[:PORT] -challenge HEX (-upload URL | -out FILE)
  pqr-evidence verify-record FILE     (a handshake record from a dispute's re-measurement)
  pqr-evidence version`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Fprintln(stdout, "pqr-evidence", Version)
		return 0
	}
	if len(args) == 2 && args[0] == "verify-record" {
		return verifyRecord(args[1], stdout, stderr)
	}
	if len(args) < 2 || (args[0] != "tls" && args[0] != "ssh") {
		fmt.Fprintln(stderr, usage)
		return 2
	}
	protocol, target := args[0], args[1]
	fs := flag.NewFlagSet(protocol, flag.ContinueOnError)
	fs.SetOutput(stderr)
	challenge := fs.String("challenge", "", "the challenge, in hex, from the portal or the API")
	name := fs.String("name", "", "TLS server name, when HOST is an address")
	upload := fs.String("upload", os.Getenv("PQR_EVIDENCE_UPLOAD"), "where to send the record (https)")
	out := fs.String("out", "", "write the record to this file instead of uploading it")
	timeout := fs.Duration("timeout", 15*time.Second, "for the whole handshake")
	if err := fs.Parse(args[2:]); err != nil {
		return 2
	}
	if (*upload == "") == (*out == "") {
		fmt.Fprintln(stderr, "pqr-evidence: give exactly one of -upload and -out")
		return 2
	}
	def := 443
	if protocol == "ssh" {
		def = 22
	}
	host, port, err := wire.SplitAddr(target, def)
	if err != nil {
		fmt.Fprintln(stderr, "pqr-evidence:", err)
		return 2
	}
	addr := fmt.Sprintf("%s:%d", host, port)
	if strings.Contains(host, ":") {
		addr = fmt.Sprintf("[%s]:%d", host, port)
	}
	value, err := hex.DecodeString(strings.TrimSpace(*challenge))
	want := 32
	if protocol == "ssh" {
		want = 16
	}
	if err != nil || len(value) != want {
		fmt.Fprintf(stderr, "pqr-evidence: the challenge must be %d hex characters\n", 2*want)
		return 2
	}
	up := wire.Upload{V: wire.UploadVersion, Protocol: protocol, Addr: addr, Container: Version}
	switch protocol {
	case "tls":
		sni := host
		if *name != "" {
			sni = strings.ToLower(*name)
		}
		var c [32]byte
		copy(c[:], value)
		up.TLS, err = e4tls.Prove(addr, sni, c, *timeout)
	case "ssh":
		var c [16]byte
		copy(c[:], value)
		up.SSH, err = sshprobe.Prove(addr, c, *timeout)
	}
	if err != nil {
		fmt.Fprintln(stderr, "pqr-evidence: handshake:", err)
		return 1
	}
	body, err := json.Marshal(up)
	if err != nil {
		fmt.Fprintln(stderr, "pqr-evidence:", err)
		return 1
	}
	if *out != "" {
		if err := os.WriteFile(*out, body, 0o600); err != nil {
			fmt.Fprintln(stderr, "pqr-evidence:", err)
			return 1
		}
		fmt.Fprintf(stdout, "record written to %s (%d bytes); upload it in the portal\n", *out, len(body))
		return 0
	}
	res, err := send(*upload, body)
	if err != nil {
		fmt.Fprintln(stderr, "pqr-evidence: upload:", err)
		return 1
	}
	b, _ := json.MarshalIndent(res, "", "  ")
	fmt.Fprintln(stdout, string(b))
	if !res.Passed {
		return 1
	}
	return 0
}

// send uploads the record over https and returns the checker's answer.
func send(target string, body []byte) (*wire.Result, error) {
	u, err := url.Parse(target)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("the upload address must be https")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "pqr-evidence/"+Version)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	var res wire.Result
	if err := json.Unmarshal(b, &res); err != nil || (resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusUnprocessableEntity) {
		return nil, fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	return &res, nil
}

// verifyRecord checks a handshake record from a dispute's re-measurement,
// offline: the server's signature over the transcript, and that the record's
// claim (group, version, chain) is what the handshake proves.
func verifyRecord(path string, stdout, stderr io.Writer) int {
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(stderr, "pqr-evidence:", err)
		return 2
	}
	sum := sha256.Sum256(b)
	rec, err := record.Decode(b, hex.EncodeToString(sum[:]))
	if err != nil {
		fmt.Fprintln(stderr, "pqr-evidence:", err)
		return 1
	}
	res, err := record.Check(rec)
	if res != nil {
		fmt.Fprintf(stdout, "%s:%d (%s), observed %s from %s by prober %s\n", rec.Target.Host, rec.Target.Port, rec.Target.Addr,
			rec.Target.ObservedAt.UTC().Format(time.RFC3339), rec.Target.Region, rec.Target.ProberVersion)
		fmt.Fprintf(stdout, "group 0x%04X, suite 0x%04X, retried %v, signature scheme 0x%04X\n", res.Group, res.Suite, res.Retried, res.SigScheme)
		if res.Leaf != nil {
			fmt.Fprintf(stdout, "signed by the key of %q, issued by %q\n", res.Leaf.Subject.CommonName, res.Leaf.Issuer.CommonName)
		}
	}
	if errors.Is(err, record.ErrUnsupported) {
		fmt.Fprintln(stdout, "not checked:", err)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, "pqr-evidence: the record does not verify:", err)
		return 1
	}
	fmt.Fprintln(stdout, "verified: the server's key signed this handshake")
	return 0
}
