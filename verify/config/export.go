package config

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Verifier names this verifier and its version in stored results.
const Verifier = "config/1"

// MaxExport bounds an export the verifier reads.
const MaxExport = 256 << 10

// Export is what one configuration export says about one endpoint.
//
// TLS, OpenSSL-based servers:
//
//	nginx         ssl_ecdh_curve LIST;  ssl_conf_command Groups LIST;
//	              ssl_prefer_server_ciphers on;  ssl_conf_command Options ServerPreference;
//	openssl.cnf   Groups = LIST  (or Curves = LIST);  Options = ServerPreference
//	s_server      -groups LIST  -serverpref
//
// with the OpenSSL version anywhere ("built with OpenSSL 3.5.4", from nginx -V,
// or the output of openssl version).
//
// SSH: the output of sshd -T (its kexalgorithms line is already effective),
// or sshd_config's KexAlgorithms with the OpenSSH version ("OpenSSH_9.9p1",
// from sshd -V), against whose default list a +, - or ^ form is resolved.
//
// A line "# pqr:endpoint host:port" names the endpoint the export describes;
// without it the supplier's one endpoint of that protocol is assumed.
type Export struct {
	Endpoint   string
	Protocol   string // tls or ssh
	Source     string // nginx, openssl.cnf, s_server, sshd -T, sshd_config
	Groups     string // the OpenSSL group list as written
	ServerPref bool
	OpenSSL    string // version, e.g. 3.5.4
	Kex        string // the KexAlgorithms value as written
	OpenSSH    string // version, e.g. 9.9
}

var (
	reEndpoint = regexp.MustCompile(`pqr:endpoint\s*[=:]?\s*([A-Za-z0-9.\-\[\]:]+:[0-9]{1,5})`)
	reOpenSSL  = regexp.MustCompile(`OpenSSL[ /_]?([0-9]+\.[0-9]+\.[0-9]+[a-z]?)`)
	reOpenSSH  = regexp.MustCompile(`OpenSSH_([0-9]+\.[0-9]+)`)
)

// ParseExport reads an export. It refuses one that sets the groups or the
// key exchange twice differently, or mixes TLS and SSH settings.
func ParseExport(text string) (*Export, error) {
	if len(text) > MaxExport {
		return nil, fmt.Errorf("the export is larger than %d KB", MaxExport>>10)
	}
	e := &Export{}
	set := func(field *string, v, src string) error {
		v = strings.TrimSpace(v)
		if *field != "" && *field != v {
			return fmt.Errorf("the export sets the key exchange twice: %q and %q", *field, v)
		}
		*field, e.Source = v, src
		return nil
	}
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if m := reEndpoint.FindStringSubmatch(line); m != nil {
			ep := strings.ToLower(m[1])
			if e.Endpoint != "" && e.Endpoint != ep {
				return nil, errors.New("the export names two endpoints; send one export per endpoint")
			}
			e.Endpoint = ep
		}
		if m := reOpenSSL.FindStringSubmatch(line); m != nil && e.OpenSSL == "" {
			e.OpenSSL = m[1]
		}
		if m := reOpenSSH.FindStringSubmatch(line); m != nil && e.OpenSSH == "" {
			e.OpenSSH = m[1]
		}
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		f := strings.Fields(strings.TrimSuffix(line, ";"))
		if len(f) == 0 {
			continue
		}
		kw := f[0]
		var err error
		switch {
		case kw == "ssl_ecdh_curve" && len(f) == 2:
			err = set(&e.Groups, f[1], "nginx")
		case kw == "ssl_conf_command" && len(f) == 3 && strings.EqualFold(f[1], "Groups"):
			err = set(&e.Groups, f[2], "nginx")
		case kw == "ssl_conf_command" && len(f) >= 3 && strings.EqualFold(f[1], "Options"):
			e.ServerPref = e.ServerPref || strings.Contains(strings.ToLower(strings.Join(f[2:], " ")), "serverpreference")
		case kw == "ssl_prefer_server_ciphers" && len(f) == 2:
			e.ServerPref = strings.EqualFold(f[1], "on")
		case kw == "-groups" && len(f) >= 2:
			err = set(&e.Groups, f[1], "s_server")
		case kw == "-serverpref":
			e.ServerPref = true
		case strings.EqualFold(kw, "kexalgorithms") && len(f) == 2:
			src := "sshd_config"
			if kw == "kexalgorithms" {
				src = "sshd -T"
			}
			err = set(&e.Kex, f[1], src)
		default:
			// openssl.cnf: "Groups = LIST", "Options = ServerPreference,..."
			if k, v, ok := strings.Cut(line, "="); ok {
				k, v = strings.TrimSpace(k), strings.TrimSpace(v)
				switch {
				case strings.EqualFold(k, "Groups"), strings.EqualFold(k, "Curves"):
					err = set(&e.Groups, v, "openssl.cnf")
				case strings.EqualFold(k, "Options"):
					e.ServerPref = e.ServerPref || strings.Contains(strings.ToLower(v), "serverpreference")
				}
			}
		}
		if err != nil {
			return nil, err
		}
	}
	switch {
	case e.Groups != "" && e.Kex != "":
		return nil, errors.New("the export mixes TLS and SSH settings; send one export per endpoint")
	case e.Groups != "":
		e.Protocol = "tls"
	case e.Kex != "":
		e.Protocol = "ssh"
		if e.Source == "sshd_config" && strings.ContainsAny(e.Kex[:1], "+-^") && e.OpenSSH == "" {
			return nil, errors.New("KexAlgorithms changes the default list; include the OpenSSH version (sshd -V), or send sshd -T output")
		}
	default:
		return nil, errors.New("no key-exchange setting found: send the server's group list or sshd -T output")
	}
	return e, nil
}

// SSHDefaults is OpenSSH's default server KexAlgorithms (KEX_SERVER_KEX in
// myproposal.h) by release, from the upstream sources at each tag. A
// distribution may patch it; sshd -T output avoids the question.
var SSHDefaults = []struct {
	From string // first release with this list
	List []string
}{
	{"9.6", []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}},
	{"9.9", []string{"sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com", "mlkem768x25519-sha256",
		"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group16-sha512",
		"diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}},
	{"10.0", []string{"mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
		"curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256", "ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521"}},
}

func versionLess(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < 2; i++ {
		var x, y int
		if i < len(pa) {
			fmt.Sscan(pa[i], &x)
		}
		if i < len(pb) {
			fmt.Sscan(pb[i], &y)
		}
		if x != y {
			return x < y
		}
	}
	return false
}

// DefaultKex is the default list for an OpenSSH version, or nil before 9.6.
func DefaultKex(version string) []string {
	var out []string
	for _, d := range SSHDefaults {
		if !versionLess(version, d.From) {
			out = d.List
		}
	}
	return out
}

// Finding is one thing the verifier found.
type Finding struct {
	Kind   string `json:"kind"` // contradiction, problem, uncertain, info
	Detail string `json:"detail"`
}

// Result is the verifier's decision on one export.
type Result struct {
	Protocol, Endpoint string
	Predicted          string // the P4 class, or the effective key-exchange list
	Findings           []Finding
	E3                 bool
}

// Contradictions counts findings of that kind.
func (r *Result) Contradictions() int {
	n := 0
	for _, f := range r.Findings {
		if f.Kind == "contradiction" {
			n++
		}
	}
	return n
}

// TLSObserved is what monitoring holds for a TLS endpoint: each P4 hello's
// answer (H1 to H4, in policy.Answer's string form) and P2's support by group.
type TLSObserved struct {
	P4 map[string]string
	P2 map[string]string // group name -> supported, not_supported, or an unknown state
}

// VerifyTLS compares the configuration's predictions with the observations.
// E3 needs every P4 answer predicted and no P2 disagreement. On an OpenSSL
// release with the DEFAULT group-selection defect a disagreement is
// "uncertain": the observation decides, and no E3 is given.
func VerifyTLS(e *Export, o TLSObserved) Result {
	r := Result{Protocol: "tls", Endpoint: e.Endpoint}
	add := func(kind, f string, a ...any) { r.Findings = append(r.Findings, Finding{kind, fmt.Sprintf(f, a...)}) }
	t, err := ParseGroups(e.Groups)
	if err != nil {
		add("problem", "the group list %q cannot be read: %v", e.Groups, err)
		return r
	}
	bug := AffectedDefaultBug(e.OpenSSL, e.Groups)
	disagree := "contradiction"
	if bug {
		disagree = "uncertain"
		add("uncertain", "OpenSSL %s with DEFAULT in the list falls under CVE-2026-2673: the observation decides", e.OpenSSL)
	}
	if e.OpenSSL == "" {
		add("info", "no OpenSSL version in the export; OpenSSL 3.5 or later is assumed")
	}
	pred, class := PredictP4(t, e.ServerPref)
	r.Predicted = string(class)
	if len(o.P4) == 0 {
		add("problem", "no P4 observation of this endpoint yet")
	} else {
		for _, h := range []struct {
			name string
			want string
		}{{"H1", pred.H1.String()}, {"H2", pred.H2.String()}, {"H3", pred.H3.String()}, {"H4", pred.H4.String()}} {
			got, ok := o.P4[h.name]
			if !ok || got == "none" {
				add("problem", "P4 %s has no answer to compare", h.name)
				continue
			}
			if got != h.want {
				add(disagree, "P4 %s: the configuration predicts %s; observed %s", h.name, h.want, got)
			}
		}
	}
	listed := map[string]bool{}
	for _, g := range t.Supported() {
		listed[g.String()] = true
	}
	names := make([]string, 0, len(o.P2))
	for g := range o.P2 {
		names = append(names, g)
	}
	sort.Strings(names)
	for _, g := range names {
		switch o.P2[g] {
		case "supported":
			if !listed[g] {
				add(disagree, "P2 found %s supported; the configuration does not list it", g)
			}
		case "not_supported":
			if listed[g] {
				add(disagree, "the configuration lists %s; P2 found it not supported", g)
			}
		}
	}
	r.E3 = true
	for _, f := range r.Findings {
		if f.Kind == "contradiction" || f.Kind == "problem" || (f.Kind == "uncertain" && !strings.HasPrefix(f.Detail, "OpenSSL ")) {
			r.E3 = false
		}
	}
	return r
}

// VerifySSH compares the effective KexAlgorithms with the offer our probe saw
// (pseudo-methods such as ext-info-s and kex-strict-s removed). Order counts:
// the server's offer is its order of preference.
func VerifySSH(e *Export, offered []string) Result {
	r := Result{Protocol: "ssh", Endpoint: e.Endpoint}
	add := func(kind, f string, a ...any) { r.Findings = append(r.Findings, Finding{kind, fmt.Sprintf(f, a...)}) }
	var defaults []string
	if e.OpenSSH != "" {
		defaults = DefaultKex(e.OpenSSH)
	}
	if strings.ContainsAny(e.Kex[:1], "+-^") && defaults == nil {
		add("problem", "no default list known for OpenSSH %q; send sshd -T output", e.OpenSSH)
		return r
	}
	eff, err := SSHKex(e.Kex, defaults)
	if err != nil {
		add("problem", "KexAlgorithms cannot be read: %v", err)
		return r
	}
	r.Predicted = strings.Join(eff, ",")
	if len(offered) == 0 {
		add("problem", "no SSH observation of this endpoint yet")
		return r
	}
	if strings.Join(eff, ",") != strings.Join(offered, ",") {
		want, got := map[string]bool{}, map[string]bool{}
		for _, k := range eff {
			want[k] = true
		}
		for _, k := range offered {
			got[k] = true
			if !want[k] {
				add("contradiction", "the server offers %s; the configuration does not list it", k)
			}
		}
		for _, k := range eff {
			if !got[k] {
				add("contradiction", "the configuration lists %s; the server does not offer it", k)
			}
		}
		if len(r.Findings) == 0 {
			add("contradiction", "the server offers the same methods in another order: %s", strings.Join(offered, ","))
		}
	}
	r.E3 = r.Contradictions() == 0
	for _, f := range r.Findings {
		if f.Kind == "problem" {
			r.E3 = false
		}
	}
	return r
}
