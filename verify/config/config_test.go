package config

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/policy"
)

// TestPredictClasses: what each OpenSSL configuration must do under P4.
func TestPredictClasses(t *testing.T) {
	for _, c := range []struct {
		groups     string
		serverPref bool
		want       policy.Class
	}{
		{"DEFAULT", false, policy.RetriesForPQ},                         // hybrid alone in the first tuple
		{"X25519MLKEM768/X25519:P-256", false, policy.RetriesForPQ},     // Stage 2 lab 3
		{"X25519MLKEM768:X25519", false, policy.ClientLed},              // Stage 2 lab 2, default option
		{"X25519MLKEM768:X25519", true, policy.PrefersPQ},               // the same with server preference
		{"X25519:X25519MLKEM768", true, policy.ClassicalFirst},          // Stage 2 lab 7
		{"X25519/X25519MLKEM768", false, policy.ClassicalFirst},         // classical tuple first
		{"X25519MLKEM768", false, policy.Required},                      // hybrid only
		{"X25519:P-256:P-384", false, policy.NoHybrid},                  // Stage 2 lab 1
		{"*X25519MLKEM768:DEFAULT", false, policy.RetriesForPQ},         // prepended to the first tuple
		{"DEFAULT:-X25519MLKEM768", false, policy.NoHybrid},             // removed again
		{"?X25519MLKEM768:?nosuchgroup:X25519", true, policy.PrefersPQ}, // unknown name ignored
	} {
		tu, err := ParseGroups(c.groups)
		if err != nil {
			t.Fatalf("%q: %v", c.groups, err)
		}
		o, got := PredictP4(tu, c.serverPref)
		if got != c.want {
			t.Errorf("%q server-pref=%v: %s, want %s (%+v)", c.groups, c.serverPref, got, c.want, o)
		}
		t.Logf("%-38s pref=%-5v -> %-18s tuples=%v", c.groups, c.serverPref, got, tu)
	}
	for _, bad := range []string{"nosuchgroup", ":X25519", "X25519/", "?DEFAULT"} {
		if _, err := ParseGroups(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestDefaultBug(t *testing.T) {
	for _, c := range []struct {
		v, g string
		want bool
	}{{"3.5.4", "DEFAULT", true}, {"3.5.6", "DEFAULT", false}, {"3.6.1", "X25519:DEFAULT", true},
		{"3.6.2", "DEFAULT", false}, {"3.5.4", "X25519MLKEM768:X25519", false}, {"OpenSSL 3.5.5 30 Jan 2026", "DEFAULT", true}} {
		if got := AffectedDefaultBug(c.v, c.g); got != c.want {
			t.Errorf("%s %s: %v", c.v, c.g, got)
		}
	}
}

// TestSSHKexAgainstSshd: our reading of KexAlgorithms must equal the effective
// list the installed sshd reports with -T, for every form of the setting.
func TestSSHKexAgainstSshd(t *testing.T) {
	bin, err := exec.LookPath("sshd")
	if err != nil {
		if bin, err = exec.LookPath("/usr/sbin/sshd"); err != nil {
			t.Skip("sshd not installed")
		}
	}
	effective := func(setting string) []string { return sshdEffective(t, bin, setting) }
	defaults := effective("")
	for _, v := range []string{
		"+diffie-hellman-group14-sha1",
		"-diffie-hellman-*",
		"-sntrup761x25519-sha512@openssh.com,curve25519-sha256@libssh.org",
		"^ecdh-sha2-nistp384",
		"^ecdh-sha2-nistp384,curve25519-sha256",
		"curve25519-sha256,ecdh-sha2-nistp256",
		"-ecdh-sha2-nistp*,diffie-hellman-group1?-sha512",
	} {
		want := effective("KexAlgorithms " + v)
		got, err := SSHKex(v, defaults)
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("KexAlgorithms %s:\n got  %v\n sshd %v", v, got, want)
		} else {
			t.Logf("KexAlgorithms %-62s = sshd -T (%d methods)", v, len(got))
		}
	}
	_ = hello.X25519
}

// sshdEffective is the installed sshd's effective KexAlgorithms with one
// setting added.
func sshdEffective(t *testing.T, bin, setting string) []string {
	t.Helper()
	dir := t.TempDir()
	hk := filepath.Join(dir, "hk")
	if out, err := exec.Command("ssh-keygen", "-q", "-N", "", "-t", "ed25519", "-f", hk).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, out)
	}
	cfg := filepath.Join(dir, "cfg")
	os.WriteFile(cfg, []byte(fmt.Sprintf("HostKey %s\n%s\n", hk, setting)), 0o600)
	out, err := exec.Command(bin, "-T", "-f", cfg).CombinedOutput()
	if err != nil {
		t.Fatalf("sshd -T: %v %s", err, out)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "kexalgorithms ") {
			return strings.Split(strings.TrimPrefix(l, "kexalgorithms "), ",")
		}
	}
	t.Fatal("no kexalgorithms line")
	return nil
}
