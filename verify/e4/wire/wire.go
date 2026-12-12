// Package wire is the evidence container's upload and the checker's answer:
// what crosses a supplier's network boundary, with no database or probe
// machinery behind it, so the container stays small.
package wire

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"

	"github.com/paymanprime/rating_pqc/probe/e4tls"
	"github.com/paymanprime/rating_pqc/probe/sshprobe"
)

// Version of the upload format and of the checkers.
const (
	UploadVersion = 1
	MaxUpload     = 1 << 20
)

// Upload is what the container sends.
type Upload struct {
	V         int              `json:"v"`
	Protocol  string           `json:"protocol"` // tls or ssh
	Addr      string           `json:"addr"`     // host:port the container dialled
	Container string           `json:"container,omitempty"`
	TLS       *e4tls.Record    `json:"tls,omitempty"`
	SSH       *sshprobe.Record `json:"ssh,omitempty"`
}

// Parse reads an upload, refusing anything malformed before any check.
func Parse(raw []byte) (*Upload, error) {
	if len(raw) > MaxUpload {
		return nil, fmt.Errorf("upload of %d bytes, over %d", len(raw), MaxUpload)
	}
	var u Upload
	if err := json.Unmarshal(raw, &u); err != nil {
		return nil, fmt.Errorf("upload: %w", err)
	}
	if u.V != UploadVersion {
		return nil, fmt.Errorf("upload version %d; this server reads %d", u.V, UploadVersion)
	}
	host, port, err := SplitAddr(u.Addr, 0)
	if err != nil {
		return nil, err
	}
	switch {
	case u.Protocol == "tls" && u.TLS != nil && u.SSH == nil:
		u.TLS.Name = strings.ToLower(u.TLS.Name)
	case u.Protocol == "ssh" && u.SSH != nil && u.TLS == nil:
		u.SSH.Endpoint = Endpoint("ssh", host, port)
	default:
		return nil, errors.New("upload: protocol and record do not match")
	}
	return &u, nil
}

// SplitAddr reads host[:port], with def as the port when none is given.
func SplitAddr(addr string, def int) (string, int, error) {
	host, ps, err := net.SplitHostPort(addr)
	if err != nil {
		if def == 0 {
			return "", 0, fmt.Errorf("address %q: %w", addr, err)
		}
		host, ps = addr, strconv.Itoa(def)
	}
	port, err := strconv.Atoi(ps)
	if err != nil || port < 1 || port > 65535 || host == "" || len(host) > 253 {
		return "", 0, fmt.Errorf("address %q", addr)
	}
	return strings.ToLower(strings.TrimSuffix(host, ".")), port, nil
}

// Endpoint is the name a challenge is bound to: the server name for TLS
// (which the certificate must cover), host:port for SSH, which has no name.
func Endpoint(protocol, host string, port int) string {
	if protocol == "ssh" {
		return net.JoinHostPort(strings.ToLower(host), strconv.Itoa(port))
	}
	return strings.ToLower(host)
}

// Result is what the uploader is told, and what is stored.
type Result struct {
	ID       string   `json:"id,omitempty"`
	Passed   bool     `json:"passed"`
	Reason   string   `json:"reason,omitempty"`
	Endpoint string   `json:"endpoint"`
	KEX      string   `json:"kex,omitempty"`
	Offer    []string `json:"offer,omitempty"`
	Retried  bool     `json:"retried,omitempty"`
	Chain    []string `json:"chain,omitempty"`
	HostKey  string   `json:"host_key,omitempty"`
	Agrees   *bool    `json:"agrees_with_outside_probes,omitempty"`
	Label    string   `json:"label"`
}

// Label is how every result is described: what it proves and no more.
const Label = "capability on this endpoint at this time"
