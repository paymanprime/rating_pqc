// Package cmvp checks a supplier's claim of a FIPS 140-3 validated module
// against NIST's certificate page (Stage 4 plan, "Validated modules and
// maturity reports"): the certificate is active; the vendor and module name
// match the claim after case and punctuation are normalised; and every
// algorithm claimed is on the page's list of approved algorithms. Pages are
// fetched from NIST only; an unofficial mirror of CMVP data serves as a
// cross-check, and a disagreement with it is reported, never decisive.
package cmvp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// Verifier names this verifier and its version in stored results.
const Verifier = "cmvp/1"

// Sources.
const (
	PageURL   = "https://csrc.nist.gov/projects/cryptographic-module-validation-program/certificate/"
	MirrorURL = "https://ethanolivertroy.github.io/NIST-CMVP-API/api/certificates/"
	MaxPage   = 2 << 20
)

// Cert is what a certificate page says.
type Cert struct {
	Number     int
	Status     string // Active, Historical, Revoked
	Vendor     string
	Module     string
	Standard   string
	Sunset     *time.Time
	Algorithms []string
	SHA256     string // of the page as fetched
}

// Active reports the status NIST gives a certificate in use.
func (c *Cert) Active() bool { return strings.EqualFold(strings.TrimSpace(c.Status), "active") }

var (
	reTag     = regexp.MustCompile(`(?s)<[^>]*>`)
	reBlock   = regexp.MustCompile(`(?is)<(/?(?:div|p|br|li|tr|td|th|h[1-6]|ul|ol|table|tbody|thead)\b[^>]*)>`)
	reHeading = regexp.MustCompile(`(?is)<h[2-4][^>]*>(.*?)</h[2-4]>`)
	reDrop    = regexp.MustCompile(`(?is)<(script|style|noscript)[^>]*>.*?</(script|style|noscript)>`)
	reCertNo  = regexp.MustCompile(`(?i)certificate\s*#\s*([0-9]{1,6})`)
)

// lines turns a fragment of HTML into its non-empty text lines.
func lines(frag string) []string {
	frag = reBlock.ReplaceAllString(frag, "\n<$1>")
	frag = reTag.ReplaceAllString(frag, "")
	var out []string
	for _, l := range strings.Split(html.UnescapeString(frag), "\n") {
		if l = strings.Join(strings.Fields(l), " "); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// sections splits a page at its panel headings (h2 to h4): heading text to
// the HTML that follows it, up to the next heading.
func sections(page string) map[string]string {
	page = reDrop.ReplaceAllString(page, "")
	out := map[string]string{}
	idx := reHeading.FindAllStringSubmatchIndex(page, -1)
	for i, m := range idx {
		title := strings.Join(lines(page[m[2]:m[3]]), " ")
		end := len(page)
		if i+1 < len(idx) {
			end = idx[i+1][0]
		}
		if _, dup := out[title]; !dup {
			out[title] = page[m[1]:end]
		}
	}
	return out
}

var detailLabels = []string{"Module Name", "Standard", "Status", "Sunset Date", "Overall Level", "Caveat",
	"Security Level Exceptions", "Module Type", "Embodiment", "Description", "Software Versions",
	"Hardware Versions", "Firmware Versions", "Tested Configuration(s)", "Approved Algorithms"}

// Parse reads a certificate page. It reads text, not layout: each panel is
// found by its heading, the Details panel's values follow their labels, the
// vendor is the first line of the Vendor panel, and the approved algorithms
// are the lines of the panel so named.
func Parse(number int, page []byte) (*Cert, error) {
	if len(page) > MaxPage {
		return nil, errors.New("cmvp: page too large")
	}
	sum := sha256.Sum256(page)
	c := &Cert{Number: number, SHA256: hex.EncodeToString(sum[:])}
	s := string(page)
	if m := reCertNo.FindStringSubmatch(strings.Join(lines(s), " ")); m == nil || m[1] != strconv.Itoa(number) {
		return nil, fmt.Errorf("cmvp: the page is not certificate #%d", number)
	}
	secs := sections(s)
	det, ok := secs["Details"]
	if !ok {
		return nil, errors.New("cmvp: no Details panel")
	}
	label := map[string]bool{}
	for _, l := range detailLabels {
		label[l] = true
	}
	fields := map[string][]string{}
	cur := ""
	for _, l := range lines(det) {
		if k := strings.TrimSuffix(l, ":"); label[k] {
			cur = k
			continue
		}
		if cur != "" {
			fields[cur] = append(fields[cur], l)
		}
	}
	first := func(k string) string {
		if v := fields[k]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	c.Module, c.Standard, c.Status = first("Module Name"), first("Standard"), first("Status")
	if d := first("Sunset Date"); d != "" {
		if t, err := time.Parse("1/2/2006", d); err == nil {
			c.Sunset = &t
		}
	}
	if v, ok := secs["Vendor"]; ok {
		if ls := lines(v); len(ls) > 0 {
			c.Vendor = ls[0]
		}
	}
	for title, frag := range secs {
		if strings.Contains(strings.ToLower(title), "algorithm") {
			c.Algorithms = append(c.Algorithms, lines(frag)...)
		}
	}
	c.Algorithms = append(c.Algorithms, fields["Approved Algorithms"]...)
	if c.Module == "" || c.Status == "" || c.Vendor == "" {
		return nil, errors.New("cmvp: module name, status or vendor not found on the page")
	}
	return c, nil
}

// Claim is what the supplier says about its module.
type Claim struct {
	Number     int
	Vendor     string
	Module     string
	Algorithms []string
}

var (
	reClaimNo = regexp.MustCompile(`(?i)(?:certificate|cert\.?|cmvp)\s*(?:number|no\.?)?\s*[:#]?\s*#?\s*([0-9]{3,6})\b`)
	reField   = regexp.MustCompile(`(?im)^\s*(vendor|module|algorithms?)\s*[:=]\s*(.+?)\s*$`)
)

// ParseClaim reads a claim from an answer's text: a certificate number
// ("CMVP certificate #4985", "Certificate: 4985") and lines "Vendor: ...",
// "Module: ..." and "Algorithms: ML-KEM-768, ML-DSA-65".
func ParseClaim(text string) (Claim, error) {
	var c Claim
	m := reClaimNo.FindStringSubmatch(text)
	if m == nil {
		return c, errors.New("no CMVP certificate number in the answer")
	}
	c.Number, _ = strconv.Atoi(m[1])
	for _, f := range reField.FindAllStringSubmatch(text, -1) {
		switch strings.ToLower(f[1]) {
		case "vendor":
			c.Vendor = f[2]
		case "module":
			c.Module = f[2]
		default:
			for _, a := range strings.FieldsFunc(f[2], func(r rune) bool { return r == ',' || r == ';' }) {
				if a = strings.TrimSpace(a); a != "" {
					c.Algorithms = append(c.Algorithms, a)
				}
			}
		}
	}
	if c.Vendor == "" || c.Module == "" {
		return c, errors.New("name the vendor and the module as the certificate does (lines \"Vendor: ...\" and \"Module: ...\")")
	}
	return c, nil
}

// norm keeps letters and digits, lower-cased: "OVH SAS" and "ovh, s.a.s." agree.
func norm(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// paramSet strips a trailing parameter set ("-768", "-65", "-128s") from an
// algorithm name, for pages that list the family only.
var paramSet = regexp.MustCompile(`[-_ ](?:44|65|87|512|768|1024|128[sf]|192[sf]|256[sf])$`)

// Finding is one thing the check found.
type Finding struct {
	Kind   string `json:"kind"` // problem, contradiction, info
	Detail string `json:"detail"`
}

// Result is the decision on one claim.
type Result struct {
	Cert     int
	Findings []Finding
	E3       bool
}

// Check compares a claim with the certificate page. E3 needs all three
// checks to pass.
func Check(cl Claim, c *Cert) Result {
	r := Result{Cert: cl.Number}
	add := func(kind, f string, a ...any) { r.Findings = append(r.Findings, Finding{kind, fmt.Sprintf(f, a...)}) }
	if !c.Active() {
		add("problem", "certificate #%d is %s, not active", c.Number, c.Status)
	}
	if norm(cl.Vendor) != norm(c.Vendor) {
		add("contradiction", "the claim names vendor %q; the certificate names %q", cl.Vendor, c.Vendor)
	}
	if norm(cl.Module) != norm(c.Module) {
		add("contradiction", "the claim names module %q; the certificate names %q", cl.Module, c.Module)
	}
	listed := make([]string, len(c.Algorithms))
	for i, a := range c.Algorithms {
		listed[i] = norm(a)
	}
	for _, a := range cl.Algorithms {
		want, family := norm(a), norm(paramSet.ReplaceAllString(strings.TrimSpace(a), ""))
		found, byFamily := false, false
		for _, l := range listed {
			if strings.Contains(l, want) {
				found = true
			} else if family != "" && strings.Contains(l, family) {
				byFamily = true
			}
		}
		switch {
		case found:
		case byFamily:
			add("info", "%s: the certificate lists the family; it does not name the parameter set", a)
		default:
			add("contradiction", "the certificate does not list %s", a)
		}
	}
	if len(cl.Algorithms) == 0 {
		add("problem", "the claim names no algorithms")
	}
	r.E3 = true
	for _, f := range r.Findings {
		if f.Kind != "info" {
			r.E3 = false
		}
	}
	return r
}

// Client fetches certificate pages from NIST, and mirror records for the
// cross-check.
type Client struct {
	HTTP      *http.Client
	PageBase  string // default PageURL
	Mirror    string // default MirrorURL; "-" turns the cross-check off
	UserAgent string
}

func (cl *Client) get(ctx context.Context, url string, max int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	ua := cl.UserAgent
	if ua == "" {
		ua = "pqr-cmvp-verifier/1 (+https://pqr.example/method)"
	}
	req.Header.Set("User-Agent", ua)
	hc := cl.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s: larger than %d bytes", url, max)
	}
	return b, nil
}

// Fetch gets and parses certificate n's page from NIST.
func (cl *Client) Fetch(ctx context.Context, n int) (*Cert, error) {
	if n <= 0 || n > 999999 {
		return nil, fmt.Errorf("cmvp: certificate number %d", n)
	}
	base := cl.PageBase
	if base == "" {
		base = PageURL
	}
	b, err := cl.get(ctx, base+strconv.Itoa(n), MaxPage)
	if err != nil {
		return nil, err
	}
	return Parse(n, b)
}

// CrossCheck compares a parsed page with the mirror's record. It returns the
// disagreements, for the log and the signer; an unreachable mirror is not one.
func (cl *Client) CrossCheck(ctx context.Context, c *Cert) []string {
	if cl.Mirror == "-" {
		return nil
	}
	base := cl.Mirror
	if base == "" {
		base = MirrorURL
	}
	b, err := cl.get(ctx, base+strconv.Itoa(c.Number)+".json", 1<<20)
	if err != nil {
		return nil
	}
	var rec struct {
		Certificate struct {
			Status     string `json:"status"`
			VendorName string `json:"vendor_name"`
			ModuleName string `json:"module_name"`
		} `json:"certificate"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(&rec); err != nil {
		return []string{"the mirror's record could not be read"}
	}
	var out []string
	m := rec.Certificate
	if m.Status != "" && !strings.EqualFold(m.Status, c.Status) {
		out = append(out, fmt.Sprintf("the mirror gives status %q; NIST's page %q", m.Status, c.Status))
	}
	if m.VendorName != "" && norm(m.VendorName) != norm(c.Vendor) {
		out = append(out, fmt.Sprintf("the mirror gives vendor %q; NIST's page %q", m.VendorName, c.Vendor))
	}
	if m.ModuleName != "" && norm(m.ModuleName) != norm(c.Module) {
		out = append(out, fmt.Sprintf("the mirror gives module %q; NIST's page %q", m.ModuleName, c.Module))
	}
	return out
}
