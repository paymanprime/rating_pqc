package config

import (
	"os/exec"
	"reflect"
	"regexp"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/policy"
)

func TestParseExport(t *testing.T) {
	for _, c := range []struct {
		name, text           string
		proto, groups, kex   string
		pref                 bool
		ossl, ossh, endpoint string
		src                  string
	}{
		{"nginx", "# pqr:endpoint api.example.com:443\nnginx version: nginx/1.27.4\nbuilt with OpenSSL 3.5.4 30 Sep 2025\nserver {\n  ssl_ecdh_curve X25519MLKEM768:X25519;\n  ssl_prefer_server_ciphers on;\n}\n",
			"tls", "X25519MLKEM768:X25519", "", true, "3.5.4", "", "api.example.com:443", "nginx"},
		{"nginx conf command", "ssl_conf_command Groups X25519MLKEM768/X25519:P-256;\nssl_conf_command Options ServerPreference;\n",
			"tls", "X25519MLKEM768/X25519:P-256", "", true, "", "", "", "nginx"},
		{"openssl.cnf", "OpenSSL 3.6.1 27 Jan 2026 (Library: OpenSSL 3.6.1 27 Jan 2026)\n[system_default_sect]\nGroups = DEFAULT\n",
			"tls", "DEFAULT", "", false, "3.6.1", "", "", "openssl.cnf"},
		{"s_server", "openssl s_server -accept 443 -groups X25519MLKEM768 -serverpref\n",
			"tls", "", "", false, "", "", "", ""},
		{"sshd -T", "# pqr:endpoint sftp.example.com:22\nport 22\nkexalgorithms mlkem768x25519-sha256,curve25519-sha256\nhostkeyalgorithms ssh-ed25519\n",
			"ssh", "", "mlkem768x25519-sha256,curve25519-sha256", false, "", "", "sftp.example.com:22", "sshd -T"},
		{"sshd_config", "OpenSSH_9.9p1, OpenSSL 3.0.13\nKexAlgorithms -sntrup761x25519-sha512*\n",
			"ssh", "", "-sntrup761x25519-sha512*", false, "3.0.13", "9.9", "", "sshd_config"},
	} {
		e, err := ParseExport(c.text)
		if c.name == "s_server" { // one line holds both flags
			e, err = ParseExport("-groups X25519MLKEM768\n-serverpref\n")
			c.groups, c.pref, c.src = "X25519MLKEM768", true, "s_server"
		}
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		want := Export{Endpoint: c.endpoint, Protocol: c.proto, Source: c.src, Groups: c.groups, ServerPref: c.pref, OpenSSL: c.ossl, Kex: c.kex, OpenSSH: c.ossh}
		if *e != want {
			t.Errorf("%s:\n got  %+v\n want %+v", c.name, *e, want)
		}
	}
	for _, bad := range []struct{ name, text, want string }{
		{"nothing", "server { listen 443; }", "no key-exchange setting"},
		{"two lists", "ssl_ecdh_curve X25519;\nssl_conf_command Groups X25519MLKEM768;", "twice"},
		{"both protocols", "ssl_ecdh_curve X25519;\nkexalgorithms curve25519-sha256", "mixes"},
		{"two endpoints", "# pqr:endpoint a.example:443\n# pqr:endpoint b.example:443\nssl_ecdh_curve X25519;", "two endpoints"},
		{"relative without version", "KexAlgorithms +diffie-hellman-group14-sha1", "OpenSSH version"},
		{"too large", strings.Repeat("#", MaxExport+1), "larger"},
	} {
		if _, err := ParseExport(bad.text); err == nil || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%s: %v", bad.name, err)
		}
	}
}

// observe gives what a server configured with groups would show P4 and P2:
// the predictions themselves, so a perfect server agrees.
func observe(t *testing.T, groups string, pref bool) TLSObserved {
	tu, err := ParseGroups(groups)
	if err != nil {
		t.Fatal(err)
	}
	o, _ := PredictP4(tu, pref)
	p2 := map[string]string{}
	listed := map[hello.Group]bool{}
	for _, g := range tu.Supported() {
		listed[g] = true
	}
	for _, g := range []hello.Group{hello.X25519MLKEM768, hello.SecP256r1MLKEM768, hello.SecP384r1MLKEM1024, hello.X25519, hello.P256, hello.P384} {
		p2[g.String()] = map[bool]string{true: "supported", false: "not_supported"}[listed[g]]
	}
	return TLSObserved{P4: map[string]string{"H1": o.H1.String(), "H2": o.H2.String(), "H3": o.H3.String(), "H4": o.H4.String()}, P2: p2}
}

func TestVerifyTLS(t *testing.T) {
	ex := func(text string) *Export {
		e, err := ParseExport(text)
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	// Agreement earns E3.
	r := VerifyTLS(ex("built with OpenSSL 3.6.5\nssl_ecdh_curve X25519MLKEM768/X25519:P-256;"), observe(t, "X25519MLKEM768/X25519:P-256", false))
	if !r.E3 || r.Predicted != string(policy.RetriesForPQ) {
		t.Errorf("agreement: %+v", r)
	}
	// The export says the hybrid comes first with server preference; the
	// server actually follows the client: H2 disagrees, a contradiction.
	r = VerifyTLS(ex("built with OpenSSL 3.6.5\nssl_ecdh_curve X25519MLKEM768:X25519;\nssl_prefer_server_ciphers on;"), observe(t, "X25519MLKEM768:X25519", false))
	if r.E3 || r.Contradictions() != 1 || !strings.Contains(r.Findings[0].Detail, "P4 H2") {
		t.Errorf("server preference claimed, not observed: %+v", r)
	}
	// A group the server supports but the export omits.
	o := observe(t, "X25519MLKEM768:X25519:P-256", false)
	r = VerifyTLS(ex("ssl_ecdh_curve X25519MLKEM768:X25519;"), o)
	if r.E3 || r.Contradictions() != 1 || !strings.Contains(r.Findings[len(r.Findings)-1].Detail, "P2 found P-256 supported") {
		t.Errorf("P2 disagreement: %+v", r)
	}
	// The DEFAULT defect: a disagreement is uncertain, not a contradiction,
	// and earns no E3; agreement under the defect still earns E3.
	lab5 := TLSObserved{P4: map[string]string{"H1": "sh:X25519MLKEM768", "H2": "sh:X25519", "H3": "sh:X25519", "H4": "sh:X25519MLKEM768"}}
	r = VerifyTLS(ex("OpenSSL 3.5.5\nGroups = DEFAULT:-X448"), lab5)
	if r.E3 || r.Contradictions() != 0 {
		t.Errorf("defect, disagreement: %+v", r)
	}
	r = VerifyTLS(ex("OpenSSL 3.5.5\nGroups = DEFAULT:-X448"), observe(t, "DEFAULT:-X448", false))
	if !r.E3 {
		t.Errorf("defect, agreement: %+v", r)
	}
	// No observation yet: no E3, no contradiction.
	r = VerifyTLS(ex("Groups = X25519"), TLSObserved{})
	if r.E3 || r.Contradictions() != 0 {
		t.Errorf("unobserved: %+v", r)
	}
}

func TestVerifySSH(t *testing.T) {
	e, _ := ParseExport("kexalgorithms mlkem768x25519-sha256,curve25519-sha256")
	if r := VerifySSH(e, []string{"mlkem768x25519-sha256", "curve25519-sha256"}); !r.E3 {
		t.Errorf("sshd -T agrees: %+v", r)
	}
	if r := VerifySSH(e, []string{"curve25519-sha256", "mlkem768x25519-sha256"}); r.E3 || !strings.Contains(r.Findings[0].Detail, "another order") {
		t.Errorf("order: %+v", r)
	}
	if r := VerifySSH(e, []string{"mlkem768x25519-sha256", "curve25519-sha256", "diffie-hellman-group14-sha1"}); r.E3 || r.Contradictions() != 1 {
		t.Errorf("extra method: %+v", r)
	}
	e, _ = ParseExport("OpenSSH_10.2p1\nKexAlgorithms -sntrup761x25519-sha512*,ecdh-sha2-nistp521")
	want := []string{"mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384"}
	if r := VerifySSH(e, want); !r.E3 {
		t.Errorf("relative to 10.x: %+v", r)
	}
	e, _ = ParseExport("OpenSSH_8.9p1\nKexAlgorithms +diffie-hellman-group14-sha1")
	if r := VerifySSH(e, want); r.E3 || !strings.Contains(r.Findings[0].Detail, "no default list") {
		t.Errorf("unknown version: %+v", r)
	}
	if got := DefaultKex("9.8"); !reflect.DeepEqual(got, SSHDefaults[0].List) {
		t.Errorf("9.8: %v", got)
	}
	if got := DefaultKex("10.6"); !reflect.DeepEqual(got, SSHDefaults[2].List) {
		t.Errorf("10.6: %v", got)
	}
}

// TestDefaultsAgainstSshd: the table's list for the installed OpenSSH equals
// what its sshd -T reports with no KexAlgorithms set.
func TestDefaultsAgainstSshd(t *testing.T) {
	bin, err := exec.LookPath("sshd")
	if err != nil {
		if bin, err = exec.LookPath("/usr/sbin/sshd"); err != nil {
			t.Skip("sshd not installed")
		}
	}
	out, _ := exec.Command(bin, "-V").CombinedOutput()
	m := regexp.MustCompile(`OpenSSH_([0-9]+\.[0-9]+)`).FindSubmatch(out)
	if m == nil {
		t.Skipf("version: %s", out)
	}
	got := sshdEffective(t, bin, "")
	if want := DefaultKex(string(m[1])); !reflect.DeepEqual(got, want) {
		t.Errorf("OpenSSH %s:\n sshd -T %v\n table   %v", m[1], got, want)
	}
}

func FuzzParseExport(f *testing.F) {
	f.Add("# pqr:endpoint a.example:443\nbuilt with OpenSSL 3.5.4\nssl_ecdh_curve X25519MLKEM768/X25519:P-256;\nssl_prefer_server_ciphers on;\n")
	f.Add("OpenSSH_9.9p1\nKexAlgorithms -sntrup761x25519-sha512*,^mlkem768x25519-sha256\n")
	f.Fuzz(func(t *testing.T, text string) {
		e, err := ParseExport(text)
		if err != nil {
			return
		}
		if e.Protocol == "tls" {
			VerifyTLS(e, TLSObserved{P4: map[string]string{"H1": "sh:X25519"}, P2: map[string]string{"X25519": "supported"}})
		} else {
			VerifySSH(e, []string{"curve25519-sha256"})
		}
	})
}
