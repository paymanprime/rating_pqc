package site

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Stage 5 (operations, "Private bug bounty"; SOC-22): the site publishes how
// to report a vulnerability, at /security and in /.well-known/security.txt
// (RFC 9116). The private bounty's invited researchers work from the
// platform's brief (docs/policy/bug-bounty.md); anyone else reports here.

// SecurityTxtExpires is the security.txt Expires date. RFC 9116 asks that it
// be less than a year ahead; TestSecurityTxtExpiry fails 60 days before it,
// so it is reviewed with the policy rather than left to lapse.
var SecurityTxtExpires = time.Date(2027, 11, 30, 23, 59, 59, 0, time.UTC)

// SecurityEmail is where reports go: the configured address, or security@
// the site's own domain.
func (c Config) SecurityEmail() string {
	if c.SecurityContact != "" {
		return c.SecurityContact
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return "security@" + u.Hostname()
}

func (s *Server) securityTxt(w http.ResponseWriter, _ *http.Request) {
	base := strings.TrimSuffix(s.Cfg.BaseURL, "/")
	var b strings.Builder
	if e := s.Cfg.SecurityEmail(); e != "" {
		fmt.Fprintf(&b, "Contact: mailto:%s\n", e)
	}
	fmt.Fprintf(&b, "Expires: %s\n", SecurityTxtExpires.Format(time.RFC3339))
	fmt.Fprintf(&b, "Policy: %s/security\n", base)
	b.WriteString("Preferred-Languages: en\n")
	fmt.Fprintf(&b, "Canonical: %s/.well-known/security.txt\n", base)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_, _ = w.Write([]byte(b.String()))
}
