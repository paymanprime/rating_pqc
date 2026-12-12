// Package config reads the key-exchange settings in a supplier's configuration
// export, works out what a server so configured must answer to our probes, and
// compares that with what the probes saw. A configuration that predicts the
// observations earns E3; one that contradicts them is a contradiction.
package config

import (
	"errors"
	"fmt"
	"path"
	"strconv"
	"strings"

	"github.com/paymanprime/rating_pqc/probe/hello"
	"github.com/paymanprime/rating_pqc/probe/policy"
)

// ---------- OpenSSL group lists (SSL_CTX_set1_groups_list, OpenSSL 3.5 and later) ----------

// Entry is one group in a list, with the list's prefixes.
type Entry struct {
	Group    hello.Group
	KeyShare bool // "*": a client sends a key share for it
}

// Tuples is an ordered list of group tuples: the server's order of preference
// between tuples, with groups of comparable strength inside each.
type Tuples [][]Entry

// DefaultGroups is OpenSSL 3.5's built-in list, from its source (ssl/t1_lib.c).
// The lab checks it against `openssl` 3.5 before this verifier grades anything.
const DefaultGroups = "?*X25519MLKEM768 / ?*X25519:?secp256r1 / ?X448:?secp384r1:?secp521r1 / ?ffdhe2048:?ffdhe3072"

var groupNames = map[string]hello.Group{
	"x25519mlkem768": hello.X25519MLKEM768, "secp256r1mlkem768": hello.SecP256r1MLKEM768,
	"secp384r1mlkem1024": hello.SecP384r1MLKEM1024, "mlkem768": hello.MLKEM768, "mlkem1024": hello.MLKEM1024,
	"x25519": hello.X25519, "secp256r1": hello.P256, "prime256v1": hello.P256, "p-256": hello.P256,
	"secp384r1": hello.P384, "p-384": hello.P384, "secp521r1": hello.P521, "p-521": hello.P521,
	"ffdhe2048": hello.FFDHE2048, "ffdhe3072": hello.FFDHE3072, "x448": 0x001E,
}

// ParseGroups parses an OpenSSL group string: ":" separates groups, "/"
// separates tuples, "*" marks a predicted key share, "?" ignores an unknown
// name, "-" removes a group named earlier, and DEFAULT stands for the built-in
// list, groups prepended to it with ":" joining its first tuple.
func ParseGroups(s string) (Tuples, error) {
	if strings.HasPrefix(s, ":") || strings.HasPrefix(s, "/") || strings.HasSuffix(s, ":") || strings.HasSuffix(s, "/") {
		return nil, errors.New("separator at the start or end")
	}
	var out Tuples
	cur := []Entry{}
	seen := map[hello.Group]bool{}
	for ti, tuple := range strings.Split(s, "/") {
		if ti > 0 {
			out = append(out, cur)
			cur = []Entry{}
		}
		for _, raw := range strings.Split(strings.TrimSpace(tuple), ":") {
			name := strings.TrimSpace(raw)
			var star, ignore, remove bool
			for len(name) > 0 && strings.ContainsRune("*?-", rune(name[0])) {
				switch name[0] {
				case '*':
					star = true
				case '?':
					ignore = true
				case '-':
					remove = true
				}
				name = name[1:]
			}
			if strings.EqualFold(name, "DEFAULT") {
				if ignore || remove {
					return nil, errors.New("only * may precede DEFAULT")
				}
				def, _ := ParseGroups(DefaultGroups)
				for di, dt := range def {
					if di > 0 {
						out = append(out, cur)
						cur = []Entry{}
					}
					for _, e := range dt {
						if !seen[e.Group] {
							seen[e.Group] = true
							cur = append(cur, e)
						}
					}
				}
				continue
			}
			g, ok := groupNames[strings.ToLower(name)]
			if !ok {
				if ignore {
					continue
				}
				return nil, fmt.Errorf("unknown group %q", name)
			}
			if remove {
				delete(seen, g)
				for i := range out {
					out[i] = drop(out[i], g)
				}
				cur = drop(cur, g)
				continue
			}
			if seen[g] {
				continue // a duplicate is ignored
			}
			seen[g] = true
			cur = append(cur, Entry{Group: g, KeyShare: star})
		}
	}
	out = append(out, cur)
	var clean Tuples
	for _, t := range out {
		if len(t) > 0 {
			clean = append(clean, t)
		}
	}
	if len(clean) == 0 {
		return nil, errors.New("no groups")
	}
	return clean, nil
}

func drop(t []Entry, g hello.Group) []Entry {
	var out []Entry
	for _, e := range t {
		if e.Group != g {
			out = append(out, e)
		}
	}
	return out
}

// Select is OpenSSL's documented TLS 1.3 server choice: tuples in order; in
// each, a group the client sent a share for wins outright (a ServerHello), or
// failing that a group the client supports is asked for (a HelloRetryRequest).
// Within a tuple the client's order decides unless the server sets
// SSL_OP_SERVER_PREFERENCE.
func Select(t Tuples, serverPref bool, supported, shares []hello.Group) policy.Answer {
	in := func(g hello.Group, l []hello.Group) bool {
		for _, x := range l {
			if x == g {
				return true
			}
		}
		return false
	}
	inTuple := func(g hello.Group, tu []Entry) bool {
		for _, e := range tu {
			if e.Group == g {
				return true
			}
		}
		return false
	}
	for _, tu := range t {
		if !serverPref {
			for _, g := range shares {
				if inTuple(g, tu) {
					return policy.Answer{Kind: hello.KindServerHello, Group: g}
				}
			}
			for _, g := range supported {
				if inTuple(g, tu) {
					return policy.Answer{Kind: hello.KindHelloRetryRequest, Group: g}
				}
			}
		} else {
			for _, e := range tu {
				if in(e.Group, shares) {
					return policy.Answer{Kind: hello.KindServerHello, Group: e.Group}
				}
			}
			for _, e := range tu {
				if in(e.Group, supported) {
					return policy.Answer{Kind: hello.KindHelloRetryRequest, Group: e.Group}
				}
			}
		}
	}
	return policy.Answer{Kind: hello.KindAlert, Alert: 40}
}

// PredictP4 gives the answers a server with this configuration must give to
// the five P4 observations (Stage 2), and so its policy class.
func PredictP4(t Tuples, serverPref bool) (policy.Obs, policy.Class) {
	hy, x := hello.X25519MLKEM768, hello.X25519
	o := policy.Obs{
		H1: Select(t, serverPref, []hello.Group{hy, x}, []hello.Group{hy, x}),
		H2: Select(t, serverPref, []hello.Group{x, hy}, []hello.Group{x, hy}),
		H3: Select(t, serverPref, []hello.Group{hy, x}, []hello.Group{x}),
		H4: Select(t, serverPref, []hello.Group{hy}, nil),
		C:  Select(t, serverPref, []hello.Group{x, hello.P256, hello.P384}, []hello.Group{x}),
	}
	return o, policy.Classify(o)
}

// Supported lists every group in the configuration, for comparison with P2.
func (t Tuples) Supported() []hello.Group {
	var out []hello.Group
	for _, tu := range t {
		for _, e := range tu {
			out = append(out, e.Group)
		}
	}
	return out
}

// AffectedDefaultBug reports whether an OpenSSL version and group string fall
// under CVE-2026-2673 (DEFAULT in the list; fixed in 3.5.6 and 3.6.2). If so,
// the server may choose another group than the configuration says.
func AffectedDefaultBug(version, groups string) bool {
	if !strings.Contains(strings.ToUpper(groups), "DEFAULT") {
		return false
	}
	p := strings.SplitN(strings.TrimPrefix(version, "OpenSSL "), ".", 3)
	if len(p) < 3 {
		return true // unknown version: assume affected
	}
	maj, _ := strconv.Atoi(p[0])
	mn, _ := strconv.Atoi(p[1])
	pat, _ := strconv.Atoi(strings.TrimRightFunc(p[2], func(r rune) bool { return r < '0' || r > '9' }))
	switch {
	case maj == 3 && mn == 5:
		return pat < 6
	case maj == 3 && mn == 6:
		return pat < 2
	}
	return false
}

// ---------- OpenSSH sshd ----------

// SSHKex returns the effective KexAlgorithms. Lines from `sshd -T` (lower-case
// keyword, already effective) are taken as they are. A KexAlgorithms value
// from sshd_config may start with "+" (append), "-" (remove, with wildcards)
// or "^" (prepend), relative to the version's default list.
func SSHKex(value string, defaults []string) ([]string, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return defaults, nil
	}
	split := func(s string) []string {
		var out []string
		for _, x := range strings.Split(s, ",") {
			if x = strings.TrimSpace(x); x != "" {
				out = append(out, x)
			}
		}
		return out
	}
	switch value[0] {
	case '+':
		out := append([]string{}, defaults...)
		for _, a := range split(value[1:]) {
			if !contains(out, a) {
				out = append(out, a)
			}
		}
		return out, nil
	case '^':
		add := split(value[1:])
		out := append([]string{}, add...)
		for _, d := range defaults {
			if !contains(add, d) {
				out = append(out, d)
			}
		}
		return out, nil
	case '-':
		pats := split(value[1:])
		var out []string
		for _, d := range defaults {
			hit := false
			for _, p := range pats {
				if ok, err := path.Match(p, d); err == nil && ok {
					hit = true
				}
			}
			if !hit {
				out = append(out, d)
			}
		}
		return out, nil
	}
	return split(value), nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
