package site

import (
	"bufio"
	"context"
	_ "embed"
	"errors"
	"net"
	"net/mail"
	"regexp"
	"strings"

	"github.com/paymanprime/rating_pqc/discovery/idna"
	"github.com/paymanprime/rating_pqc/pki/psl"
)

//go:embed assets/free_email_domains.txt
var freeDomainsText string

var freeDomains = func() map[string]bool {
	m := map[string]bool{}
	s := bufio.NewScanner(strings.NewReader(freeDomainsText))
	for s.Scan() {
		l := strings.TrimSpace(s.Text())
		if l != "" && !strings.HasPrefix(l, "#") {
			m[strings.ToLower(l)] = true
		}
	}
	return m
}()

// EmailChecker decides whether an address is a work email: its domain must
// exist in DNS (MX, or failing that an address) and must not be a free or
// disposable mail provider. It is not identity verification; the
// verification link is what proves the requester reads the mailbox.
type EmailChecker struct {
	LookupMX   func(ctx context.Context, domain string) ([]*net.MX, error)
	LookupHost func(ctx context.Context, host string) ([]string, error)
}

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// Errors from Check, worded for the form.
var (
	ErrEmailSyntax = errors.New("please enter one email address, like name@company.com")
	ErrEmailFree   = errors.New("please use your work email address; free and disposable mail providers are not accepted")
	ErrEmailDomain = errors.New("we could not find mail servers for that email domain")
)

// Check normalises an address and returns it with its domain.
func (e EmailChecker) Check(ctx context.Context, raw string) (addr, domain string, err error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 254 || strings.ContainsAny(raw, " <>,;\"\r\n\t") {
		return "", "", ErrEmailSyntax
	}
	a, err := mail.ParseAddress(raw)
	if err != nil || a.Name != "" || a.Address != raw {
		return "", "", ErrEmailSyntax
	}
	at := strings.LastIndex(raw, "@")
	local, dom := raw[:at], strings.TrimSuffix(strings.ToLower(raw[at+1:]), ".")
	if local == "" || len(local) > 64 {
		return "", "", ErrEmailSyntax
	}
	dom, err = idna.ToASCII(dom)
	if err != nil {
		return "", "", ErrEmailSyntax
	}
	labels := strings.Split(dom, ".")
	if len(labels) < 2 {
		return "", "", ErrEmailSyntax
	}
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return "", "", ErrEmailSyntax
		}
	}
	reg, err := psl.EffectiveTLDPlusOne(dom)
	if err != nil {
		return "", "", ErrEmailSyntax
	}
	if freeDomains[dom] || freeDomains[reg] || freeDomains[strings.Split(reg, ".")[0]+".*"] {
		return "", "", ErrEmailFree
	}
	mxs, err := e.LookupMX(ctx, dom)
	usable := false
	for _, mx := range mxs {
		if mx.Host != "." && mx.Host != "" {
			usable = true
		}
	}
	if err == nil && len(mxs) > 0 && !usable {
		return "", "", ErrEmailDomain // a null MX: the domain accepts no mail
	}
	if !usable {
		if hs, err := e.LookupHost(ctx, dom); err != nil || len(hs) == 0 {
			return "", "", ErrEmailDomain
		}
	}
	return local + "@" + dom, dom, nil
}
