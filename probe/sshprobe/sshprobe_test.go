package sshprobe

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// sshd starts the system's OpenSSH server on a free loopback port with the
// given extra configuration and host keys. The test is skipped without sshd.
func sshd(t *testing.T, extra string, keys ...string) string {
	t.Helper()
	bin, err := exec.LookPath("sshd")
	if err != nil {
		if bin, err = exec.LookPath("/usr/sbin/sshd"); err != nil {
			t.Skip("sshd not installed")
		}
	}
	os.MkdirAll("/run/sshd", 0o755)
	dir := t.TempDir()
	var hk []string
	for _, k := range keys { // e.g. "ed25519", "rsa:2048", "ecdsa:384"
		typ, bits, _ := strings.Cut(k, ":")
		f := filepath.Join(dir, "host_"+typ+bits)
		args := []string{"-q", "-N", "", "-t", typ, "-f", f}
		if bits != "" {
			args = append(args, "-b", bits)
		}
		if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v %s", err, out)
		}
		hk = append(hk, "HostKey "+f)
	}
	l, _ := net.Listen("tcp", "127.0.0.1:0")
	port := l.Addr().(*net.TCPAddr).Port
	l.Close()
	cfg := filepath.Join(dir, "sshd_config")
	os.WriteFile(cfg, []byte(fmt.Sprintf("Port %d\nListenAddress 127.0.0.1\n%s\nPidFile %s/pid\nUsePAM no\nStrictModes no\n%s\n",
		port, strings.Join(hk, "\n"), dir, extra)), 0o600)
	cmd := exec.Command(bin, "-D", "-e", "-f", cfg)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	for i := 0; i < 50; i++ {
		if c, err := net.Dial("tcp", addr); err == nil {
			c.Close()
			return addr
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("sshd did not start")
	return ""
}

func has(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// TestAgainstOpenSSH runs the probe against the installed OpenSSH server.
func TestAgainstOpenSSH(t *testing.T) {
	cases := []struct {
		name, extra string
		keys        []string
		wantKex     []string // must be offered
		wantKey     string
		wantBits    int
	}{
		{"defaults", "", []string{"ed25519", "ecdsa:256", "rsa:3072"},
			[]string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"}, "ssh-ed25519", 0},
		{"classical only", "KexAlgorithms curve25519-sha256", []string{"ed25519"},
			[]string{"curve25519-sha256"}, "ssh-ed25519", 0},
		{"RSA-2048 host key", "", []string{"rsa:2048"}, nil, "ssh-rsa", 2048},
		{"ECDSA P-384 host key", "", []string{"ecdsa:384"}, nil, "ecdsa-sha2-nistp384", 0},
	}
	for _, c := range cases {
		addr := sshd(t, c.extra, c.keys...)
		r, err := Probe(addr, 5*time.Second)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		for _, k := range c.wantKex {
			if !has(r.Offer.Kex, k) {
				t.Errorf("%s: %s not offered: %v", c.name, k, r.Offer.Kex)
			}
		}
		if c.name == "classical only" && len(r.Offer.Kex) != 1 {
			t.Errorf("classical only: offer %v", r.Offer.Kex)
		}
		if r.Key == nil || r.Key.Type != c.wantKey || r.Key.Bits != c.wantBits {
			t.Errorf("%s: host key %+v, want %s %d", c.name, r.Key, c.wantKey, c.wantBits)
		}
		for _, m := range r.Offer.Kex {
			if strings.HasPrefix(m, "kex-strict") || m == "ext-info-s" {
				t.Errorf("%s: marker %s left in the method list", c.name, m)
			}
		}
		t.Logf("%-20s %s | strict=%v | kex=%v | key=%s %d %s via %s", c.name, r.ServerVersion, r.Offer.Strict,
			r.Offer.Kex, r.Key.Type, r.Key.Bits, r.Key.Curve, r.Kex)
	}
}

// fake serves a scripted SSH server: pre-banner lines, a version, a KEXINIT.
func fake(t *testing.T, pre []string, version string, kex []string) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		for _, p := range pre {
			fmt.Fprintf(c, "%s\r\n", p)
		}
		fmt.Fprintf(c, "%s\r\n", version)
		bufio.NewReader(c).ReadString('\n')
		p := append([]byte{msgKexInit}, make([]byte, 16)...)
		for _, l := range []string{strings.Join(kex, ","), "ssh-mldsa44-ed25519,ssh-ed25519", "aes128-ctr", "aes128-ctr",
			"hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""} {
			p = append(p, sshString([]byte(l))...)
		}
		p = append(p, 0, 0, 0, 0, 0)
		writePacket(c, p)
		time.Sleep(200 * time.Millisecond)
	}()
	return l.Addr().String()
}

// TestOfferOnly: a server offering only methods the probe cannot run still has
// its offer recorded, including the RFC 10042 names, and a pre-banner is accepted.
func TestOfferOnly(t *testing.T) {
	kex := []string{"mlkem1024nistp384-sha384", "mlkem768nistp256-sha256", "kex-strict-s-v00@openssh.com"}
	r, err := Probe(fake(t, []string{"Authorised use only", "Monitored"}, "SSH-2.0-Example_9", kex), 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if r.PreBanner != 2 || !r.Offer.Strict || len(r.Offer.Kex) != 2 || r.Key != nil {
		t.Errorf("unexpected result %+v", r)
	}
	if _, err := Probe(fake(t, nil, "SSH-1.5-Old", kex), 3*time.Second); err == nil {
		t.Error("SSH-1.5 accepted")
	}
}

func FuzzParseKexInit(f *testing.F) {
	p := append([]byte{msgKexInit}, make([]byte, 16)...)
	for _, l := range []string{"curve25519-sha256", "ssh-ed25519", "a", "a", "m", "m", "none", "none", "", ""} {
		p = append(p, sshString([]byte(l))...)
	}
	f.Add(append(p, 0, 0, 0, 0, 0))
	f.Add(binary.BigEndian.AppendUint32(nil, 0xFFFFFFFF))
	f.Fuzz(func(t *testing.T, b []byte) {
		k, err := ParseKexInit(b)
		if err == nil && (len(k.Kex) == 0 && !k.Strict && !k.ExtInfo) {
			t.Fatal("accepted a KEXINIT with no key-exchange methods")
		}
		ParseHostKey(b)
	})
}
