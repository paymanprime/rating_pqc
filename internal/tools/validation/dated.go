package validation

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/lab"
	"github.com/paymanprime/rating_pqc/score"
)

// Stage 5's standing test (plan, "Standing tests"): V6's harness, weekly.
// For every dated rule in a profile, a lab chain the rule affects, and a
// control chain it does not, are loaded in the current stable Chrome, with
// the lab's roots trusted; a change in what Chrome does with the affected
// chain is seen before it reaches a rating. The lab runs in-process, under
// lab.test, which Chrome reaches through a host-resolver rule.

// DatedCases are the lab cases each dated rule affects, and the control.
var DatedCases = map[string]struct{ Affected, Control string }{
	"chrome-p256-ca": {Affected: "L1", Control: "L5"}, // P-256 issuing CA; P-384 chain
}

// DatedOutcome is what Chrome did with one chain: "refused" (a certificate
// error) or "loads" (the page behind it loaded).
type DatedOutcome string

// DatedResult is one rule's week.
type DatedResult struct {
	Rule      string       `json:"rule"`
	Phase     string       `json:"phase"` // before or after the rule's effective date
	Chrome    string       `json:"chrome"`
	Affected  DatedOutcome `json:"affected"`
	Control   DatedOutcome `json:"control"`
	Expected  DatedOutcome `json:"expected,omitempty"`
	Changed   bool         `json:"changed"`
	AffectErr string       `json:"affected_error,omitempty"`
}

// DatedExpect is what Chrome was last seen to do with each rule's affected
// chain, by phase ("" or absent: not yet recorded).
type DatedExpect map[string]map[string]DatedOutcome

// DatedRules are every profile's dated rules, once each.
func DatedRules() ([]score.DatedRule, error) {
	seen := map[string]bool{}
	var out []score.DatedRule
	for _, n := range append(score.ProfileNames(), supersededNames()...) {
		p, err := score.LookupProfile(n)
		if err != nil {
			return nil, err
		}
		for _, r := range p.Dated {
			if !seen[r.ID] {
				seen[r.ID] = true
				out = append(out, r)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func supersededNames() []string {
	var s []string
	for n := range score.Superseded {
		s = append(s, n)
	}
	return s
}

// RunDated runs the week's check with Chrome at chromePath.
func RunDated(ctx context.Context, chromePath string, expect DatedExpect, now time.Time) ([]DatedResult, error) {
	rules, err := DatedRules()
	if err != nil {
		return nil, err
	}
	const domain = "lab.test"
	pki, err := lab.New(domain, "", now)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer ln.Close()
	// The lab's certificates, with a page behind them, so that a chain
	// Chrome accepts loads.
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("<!doctype html><title>lab</title><p>lab"))
	})}
	go func() { _ = srv.Serve(tls.NewListener(ln, pki.TLSConfig())) }()
	defer srv.Close()
	home, err := os.MkdirTemp("", "pqr-dated-home-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(home)
	if err := trustAnchors(ctx, home, pki.Anchors); err != nil {
		return nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	c, err := StartChromeWith(ctx, chromePath, os.Geteuid() == 0,
		[]string{"--no-proxy-server", "--host-resolver-rules=MAP *." + domain + " 127.0.0.1"}, []string{"HOME=" + home})
	if err != nil {
		return nil, err
	}
	defer c.Close()
	product, err := CheckChrome(ctx, c, 0)
	if err != nil {
		return nil, err
	}
	r := &V6Runner{Chrome: c, Product: product, Region: "lab", Timeout: 20 * time.Second,
		DialTLS: func(ctx context.Context, host string, _ int) (*tls.Conn, error) {
			d := &tls.Dialer{Config: &tls.Config{ServerName: host, InsecureSkipVerify: true}} //nolint:gosec // recording what is served
			conn, err := d.DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				return nil, err
			}
			return conn.(*tls.Conn), nil
		}}
	load := func(caseID string) (DatedOutcome, string, error) {
		var label string
		for _, e := range lab.Matrix {
			if e.ID == caseID {
				label = e.Label
			}
		}
		if label == "" {
			return "", "", fmt.Errorf("dated: no lab case %s", caseID)
		}
		res := r.One(ctx, V6Endpoint{Host: label + "." + domain, Port: port})
		if strings.HasPrefix(res.Load.Error, "harness:") {
			return "", res.Load.Error, fmt.Errorf("dated: %s: %s", caseID, res.Load.Error)
		}
		if res.Load.Cert {
			return "refused", res.Load.Error, nil
		}
		if res.Load.OK {
			return "loads", "", nil
		}
		// Any other failure says nothing about the chain.
		return "", res.Load.Error, fmt.Errorf("dated: %s: Chrome could not reach the lab (%s), so the chain was not judged", caseID, res.Load.Error)
	}
	var out []DatedResult
	for _, rule := range rules {
		cases, ok := DatedCases[rule.ID]
		if !ok {
			return nil, fmt.Errorf("dated: the rule %s has no lab case (validation.DatedCases)", rule.ID)
		}
		res := DatedResult{Rule: rule.ID, Phase: "before", Chrome: product}
		if !now.Before(rule.Effective) {
			res.Phase = "after"
		}
		if res.Control, _, err = load(cases.Control); err != nil {
			return nil, err
		}
		if res.Control != "loads" {
			return nil, fmt.Errorf("dated: the control chain %s was refused: the lab's roots are not trusted, so nothing can be judged", cases.Control)
		}
		if res.Affected, res.AffectErr, err = load(cases.Affected); err != nil {
			return nil, err
		}
		res.Expected = expect[rule.ID][res.Phase]
		res.Changed = res.Expected != "" && res.Expected != res.Affected
		out = append(out, res)
	}
	return out, nil
}

// trustAnchors makes an NSS database in home that trusts the lab's roots,
// which Chrome on Linux reads from $HOME/.pki/nssdb.
func trustAnchors(ctx context.Context, home string, anchors []*x509.Certificate) error {
	db := filepath.Join(home, ".pki", "nssdb")
	if err := os.MkdirAll(db, 0o700); err != nil {
		return err
	}
	if out, err := exec.CommandContext(ctx, "certutil", "-N", "-d", "sql:"+db, "--empty-password").CombinedOutput(); err != nil {
		return fmt.Errorf("dated: certutil (libnss3-tools): %w: %s", err, out)
	}
	for i, a := range anchors {
		f := filepath.Join(home, fmt.Sprintf("anchor%d.pem", i))
		if err := os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.Raw}), 0o600); err != nil {
			return err
		}
		if out, err := exec.CommandContext(ctx, "certutil", "-A", "-d", "sql:"+db, "-n", fmt.Sprintf("pqr-lab-%d", i), "-t", "C,,", "-i", f).CombinedOutput(); err != nil {
			return fmt.Errorf("dated: certutil: %w: %s", err, out)
		}
	}
	return nil
}

// LoadDatedExpect reads the expectations.
func LoadDatedExpect(b []byte) (DatedExpect, error) {
	var e DatedExpect
	if err := json.Unmarshal(b, &e); err != nil {
		return nil, err
	}
	return e, nil
}
