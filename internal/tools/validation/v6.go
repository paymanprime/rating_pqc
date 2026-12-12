package validation

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/tenancy"
)

// V6, the 15 March test (Stage 4 plan, "The 15 March test (V6)"): the
// population is frozen on 12 February and its digest published; on the day
// the harness re-probes each endpoint, loads it in headless Chrome from two
// regions with a fresh context each time, and records whether it loads or
// fails with a certificate error; the analysis gives the detector's
// precision and recall against Chrome, remediation, and class D, with
// Wilson 95% intervals.

// V6Format names the frozen file's format.
const V6Format = "pqr-v6/1"

// V6MinChrome is the first Chrome expected to enforce the rule.
const V6MinChrome = 164

// V6Endpoint is one endpoint of the population.
type V6Endpoint struct {
	Host      string `json:"host"`
	Port      int    `json:"port"`
	Source    string `json:"source"`    // monitored or free-check
	Class     string `json:"class"`     // A, B, C or D on the freeze date
	Predicted string `json:"predicted"` // fail (B, C), mixed (D) or load (A)
	Control   bool   `json:"control,omitempty"`
}

// V6Frozen is the population, frozen.
type V6Frozen struct {
	Format    string       `json:"format"`
	Frozen    time.Time    `json:"frozen"`
	Rule      string       `json:"rule"`
	Endpoints []V6Endpoint `json:"endpoints"`
}

func predicted(class string) string {
	switch class {
	case "B", "C":
		return "fail"
	case "D":
		return "mixed"
	}
	return "load"
}

// MonitoredHosts lists the browser-facing TLS endpoints of every monitored
// supplier, for the free check that classifies them.
func MonitoredHosts(ctx context.Context, db *sql.DB) ([]string, error) {
	var tenants []string
	err := tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		rs, err := tx.QueryContext(ctx, `SELECT tenant_id::text FROM pqr.tenants_with('monitoring')`)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var t string
			if err := rs.Scan(&t); err != nil {
				return err
			}
			tenants = append(tenants, t)
		}
		return rs.Err()
	})
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, t := range tenants {
		err := tenancy.Tx(ctx, db, tenancy.ForTenant(t), func(tx *sql.Tx) error {
			rs, err := tx.QueryContext(ctx, `SELECT DISTINCT e.host FROM pqr.endpoint e JOIN pqr.tenant_supplier ts ON ts.supplier_id = e.supplier_id AND ts.tenant_id = $1
				WHERE e.browser_facing AND e.protocol = 'tls' AND e.port = 443 AND e.removed_at IS NULL
				AND NOT EXISTS (SELECT 1 FROM pqr.endpoint_exclusion x WHERE x.endpoint_id = e.id AND x.tenant_id = $1)`, t)
			if err != nil {
				return err
			}
			defer rs.Close()
			for rs.Next() {
				var h string
				if err := rs.Scan(&h); err != nil {
					return err
				}
				seen[h] = true
			}
			return rs.Err()
		})
		if err != nil {
			return nil, err
		}
	}
	out := make([]string, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out, nil
}

// FreezeV6 builds the population from finished free checks: every measured
// endpoint in class B, C or D, and a control sample of class A, as large as
// that or 500, whichever is smaller, chosen by a seeded hash. monitored
// names the checks run over the monitored suppliers' hosts; the others are
// free-check users who opted in.
func FreezeV6(ctx context.Context, db *sql.DB, checks []string, monitored map[string]bool, seed string, now time.Time) (*V6Frozen, error) {
	f := &V6Frozen{Format: V6Format, Frozen: now.UTC().Truncate(time.Second), Rule: "chrome-p256-ca-2027-03-15"}
	type row struct {
		ep  V6Endpoint
		key string
	}
	var flagged, controls []row
	seen := map[string]bool{}
	for _, check := range checks {
		rs, err := db.QueryContext(ctx, `SELECT host, class FROM endpoint WHERE check_id = $1 AND status = 'measured' AND class IN ('A', 'B', 'C', 'D')
			ORDER BY host`, check)
		if err != nil {
			return nil, err
		}
		for rs.Next() {
			var r row
			if err := rs.Scan(&r.ep.Host, &r.ep.Class); err != nil {
				rs.Close()
				return nil, err
			}
			if seen[r.ep.Host] {
				continue
			}
			seen[r.ep.Host] = true
			r.ep.Port, r.ep.Source, r.ep.Predicted = 443, "free-check", predicted(r.ep.Class)
			if monitored[check] {
				r.ep.Source = "monitored"
			}
			r.key = seededHex(seed, r.ep.Host)
			if r.ep.Class == "A" {
				controls = append(controls, r)
			} else {
				flagged = append(flagged, r)
			}
		}
		rs.Close()
		if err := rs.Err(); err != nil {
			return nil, err
		}
	}
	n := len(flagged)
	if n > 500 {
		n = 500
	}
	sort.Slice(controls, func(i, j int) bool { return controls[i].key < controls[j].key })
	if len(controls) > n {
		controls = controls[:n]
	}
	for _, r := range flagged {
		f.Endpoints = append(f.Endpoints, r.ep)
	}
	for _, r := range controls {
		r.ep.Control = true
		f.Endpoints = append(f.Endpoints, r.ep)
	}
	sort.Slice(f.Endpoints, func(i, j int) bool { return f.Endpoints[i].Host < f.Endpoints[j].Host })
	return f, nil
}

func seededHex(seed, id string) string {
	h := sha256.Sum256([]byte(seed + ":" + id))
	return hex.EncodeToString(h[:])
}

// FrozenBytes is the frozen file exactly as published; Digest is its SHA-256.
func (f *V6Frozen) FrozenBytes() []byte {
	b, _ := json.MarshalIndent(f, "", " ")
	return append(b, '\n')
}

// Digest is the SHA-256 published on the freeze date.
func Digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// V6Result is one endpoint's run from one region.
type V6Result struct {
	Host       string    `json:"host"`
	Port       int       `json:"port"`
	Region     string    `json:"region"`
	At         time.Time `json:"at"`
	Chrome     string    `json:"chrome"`
	Served     []string  `json:"served,omitempty"` // SHA-256 of each certificate served, leaf first
	ClassToday string    `json:"class_today,omitempty"`
	ProbeError string    `json:"probe_error,omitempty"`
	Load       Load      `json:"load"`
}

// V6Runner runs the day's measurements from one region.
type V6Runner struct {
	Chrome  *Chrome
	Product string
	Region  string
	Timeout time.Duration
	// Classify is the detector: the served chain's class today (A to E).
	Classify func(ctx context.Context, host string, chain []*x509.Certificate) string
	// DialTLS dials for the re-probe; tests replace it.
	DialTLS func(ctx context.Context, host string, port int) (*tls.Conn, error)
	// URL is the page Chrome loads; tests replace it.
	URL func(host string, port int) string
	Now func() time.Time
}

// CheckChrome refuses a Chrome older than the rule's first version.
func CheckChrome(ctx context.Context, c *Chrome, min int) (string, error) {
	product, major, err := c.Version(ctx)
	if err != nil {
		return "", err
	}
	if major < min {
		return product, fmt.Errorf("v6: %s is older than Chrome %d, which first enforces the rule", product, min)
	}
	return product, nil
}

// One measures one endpoint.
func (r *V6Runner) One(ctx context.Context, ep V6Endpoint) V6Result {
	now := time.Now
	if r.Now != nil {
		now = r.Now
	}
	res := V6Result{Host: ep.Host, Port: ep.Port, Region: r.Region, At: now().UTC(), Chrome: r.Product}
	dial := r.DialTLS
	if dial == nil {
		dial = func(ctx context.Context, host string, port int) (*tls.Conn, error) {
			d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 10 * time.Second},
				Config: &tls.Config{ServerName: host, InsecureSkipVerify: true}} //nolint:gosec // recording what is served, not trusting it
			c, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
			if err != nil {
				return nil, err
			}
			return c.(*tls.Conn), nil
		}
	}
	pctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	conn, err := dial(pctx, ep.Host, ep.Port)
	cancel()
	if err != nil {
		res.ProbeError = err.Error()
	} else {
		chain := conn.ConnectionState().PeerCertificates
		conn.Close()
		for _, c := range chain {
			h := sha256.Sum256(c.Raw)
			res.Served = append(res.Served, hex.EncodeToString(h[:]))
		}
		if r.Classify != nil {
			res.ClassToday = r.Classify(ctx, ep.Host, chain)
		}
	}
	u := "https://" + ep.Host + "/"
	if ep.Port != 443 {
		u = "https://" + net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port)) + "/"
	}
	if r.URL != nil {
		u = r.URL(ep.Host, ep.Port)
	}
	timeout := r.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	load, err := r.Chrome.LoadPage(ctx, u, timeout)
	if err != nil {
		load = Load{Error: "harness: " + err.Error()}
	}
	res.Load = load
	return res
}

// Measure is a proportion with its Wilson 95% interval.
type Measure struct {
	K, N   int
	P      float64
	Lo, Hi float64
	Small  bool // fewer than 300: too small to show 95% as a lower bound
}

func measure(k, n int) Measure {
	m := Measure{K: k, N: n, Small: n < 300}
	if n > 0 {
		m.P = float64(k) / float64(n)
		m.Lo, m.Hi = Wilson(k, n)
	}
	return m
}

// V6Report is the analysis of one region's results.
type V6Report struct {
	Region     string
	Chrome     string
	Endpoints  int
	Measured   int // Chrome loaded or failed on a certificate
	Other      int // network errors, timeouts
	TP, FP, FN int
	TN         int
	Precision  Measure
	Recall     Measure
	Remediated Measure // of those flagged on 12 February, the share that no longer fails
	ClassD     map[string]int
}

// AnalyseV6 compares the detector with Chrome for one region's results.
func AnalyseV6(f *V6Frozen, results []V6Result, region string) *V6Report {
	r := &V6Report{Region: region, ClassD: map[string]int{}}
	by := map[string]V6Result{}
	for _, x := range results {
		if x.Region == region {
			by[x.Host] = x
			if r.Chrome == "" {
				r.Chrome = x.Chrome
			}
		}
	}
	var flagged, fixed int
	for _, ep := range f.Endpoints {
		x, ok := by[ep.Host]
		if !ok {
			continue
		}
		r.Endpoints++
		fails := x.Load.Cert
		if !x.Load.OK && !x.Load.Cert {
			r.Other++
			continue
		}
		r.Measured++
		detected := x.ClassToday == "B" || x.ClassToday == "C" || x.ClassToday == "D"
		switch {
		case detected && fails:
			r.TP++
		case detected && !fails:
			r.FP++
		case !detected && fails:
			r.FN++
		default:
			r.TN++
		}
		if !ep.Control {
			flagged++
			if !fails {
				fixed++
			}
		}
		if ep.Class == "D" {
			if fails {
				r.ClassD["failed"]++
			} else {
				r.ClassD["loaded"]++
			}
		}
	}
	r.Precision, r.Recall, r.Remediated = measure(r.TP, r.TP+r.FP), measure(r.TP, r.TP+r.FN), measure(fixed, flagged)
	return r
}

// Markdown is the published table for one region.
func (r *V6Report) Markdown() string {
	var b strings.Builder
	fmt.Fprintf(&b, "## Region %s (%s)\n\n%d endpoints; %d measured (loaded, or failed on a certificate); %d other failures (network, timeout), not counted.\n\n",
		r.Region, r.Chrome, r.Endpoints, r.Measured, r.Other)
	row := func(name string, m Measure) {
		note := ""
		if m.Small {
			note = " (fewer than 300: too small to show 95% as a lower bound)"
		}
		fmt.Fprintf(&b, "| %s | %d of %d | %.1f%% | %.1f%% to %.1f%%%s |\n", name, m.K, m.N, 100*m.P, 100*m.Lo, 100*m.Hi, note)
	}
	b.WriteString("| Measure | Count | Estimate | Wilson 95% |\n|---|---|---:|---|\n")
	row("(a) precision: flagged today and failing in Chrome", r.Precision)
	row("(a) recall: failing in Chrome and flagged today", r.Recall)
	row("(b) remediation: flagged on 12 February, loading today", r.Remediated)
	fmt.Fprintf(&b, "\n(c) Class D paths: %d loaded, %d failed.\n\nThe target of 95%% is a point estimate; the interval is reported with it.\n",
		r.ClassD["loaded"], r.ClassD["failed"])
	return b.String()
}
