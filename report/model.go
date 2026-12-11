// Package report renders a check's results (Stage 1 plan, "The report"): an
// HTML page, a CSV, a JSON file and a PDF, all from one model, plus a
// manifest of their SHA-256 hashes and the plain-text emails.
//
// Every string that came from outside (host names, certificate subjects, CA
// owners) is data. HTML uses html/template with no "safe" functions; the PDF
// template reads the model with Typst's json() and never evaluates it as
// markup; the CSV escapes cells that a spreadsheet would read as a formula;
// emails carry no supplier names at all (T-14, Q-5).
package report

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/probe/policy"
)

// TemplateVersion changes whenever any template does.
const TemplateVersion = "report-1.1.0"

// Report is everything a report shows.
type Report struct {
	CheckID     string     `json:"check_id"`
	GeneratedAt time.Time  `json:"generated_at"`
	Summary     Summary    `json:"summary"`
	Suppliers   []Supplier `json:"suppliers"`
	Method      Method     `json:"method"`
	Appendix    []Appendix `json:"appendix"`
	// NotChecked lists input lines that were refused, with the reason.
	NotChecked []LineNote `json:"not_checked,omitempty"`
	// Manifest is filled in after rendering: file name to hex SHA-256, for
	// the files other than the HTML page itself.
	Manifest map[string]string `json:"-"`
}

// Summary counts endpoints across all suppliers.
type Summary struct {
	Suppliers   int            `json:"suppliers"`
	Endpoints   int            `json:"endpoints"`
	ByClass     map[string]int `json:"by_class"` // A to E
	Review      int            `json:"under_review"`
	NotMeasured int            `json:"not_measured"`
	Hybrid      int            `json:"hybrid"`
}

// Supplier is one registrable domain.
type Supplier struct {
	Domain    string        `json:"domain"`
	OneLine   string        `json:"summary"`
	Endpoints []EndpointRow `json:"endpoints"`
	Ask       []string      `json:"what_to_ask,omitempty"`
}

// EndpointRow is one row of a supplier's table.
type EndpointRow struct {
	Host       string       `json:"host"`
	Status     string       `json:"status"` // measured, not_measured, review
	Class      string       `json:"class,omitempty"`
	Headline   string       `json:"headline"`
	Wording    string       `json:"wording"`
	CAOwner    string       `json:"ca_owner,omitempty"`
	CertExpiry string       `json:"cert_expiry,omitempty"` // YYYY-MM-DD
	Group      string       `json:"group,omitempty"`
	Edge       string       `json:"edge,omitempty"`
	Addresses  []string     `json:"addresses,omitempty"`
	Findings   []FindingRow `json:"findings,omitempty"`
}

// FindingRow is one finding.
type FindingRow struct {
	Code          string `json:"code"`
	Title         string `json:"title"`
	Detail        string `json:"detail,omitempty"`
	Sentence      string `json:"sentence,omitempty"` // R0.1's findings carry one plain sentence (Stage 2 plan, "Wording")
	Informational bool   `json:"informational,omitempty"`
}

// formatStage2 words R0.1's findings and the detail R0.1 adds to PQF, CLS
// and HRR. No wording says a server is "vulnerable" or "non-compliant": the
// findings describe observed behaviour.
func formatStage2(code string, detail map[string]any) (FindingRow, bool) {
	str := func(k string) string { s, _ := detail[k].(string); return s }
	switch code {
	case classify.FindPOL:
		c := policy.Class(str("class"))
		return FindingRow{Detail: classify.PolicyHeadline(c), Sentence: classify.PolicyWording(c)}, true
	case classify.FindSPLIT:
		return FindingRow{Sentence: classify.SplitWording}, true
	case classify.FindPQLOST:
		return FindingRow{Sentence: classify.PQLostWording}, true
	case classify.FindDRAFT:
		return FindingRow{Sentence: classify.DraftWording}, true
	case classify.FindPQF:
		cause, ok := detail["cause"]
		if !ok {
			return FindingRow{}, false // an R0 check: Stage 1's wording
		}
		var parts []string
		if rs, ok := detail["regions"].([]any); ok && len(rs) > 0 {
			var ss []string
			for _, r := range rs {
				ss = append(ss, fmt.Sprint(r))
			}
			parts = append(parts, "from "+strings.Join(ss, " and "))
		}
		if a := str("alert"); a != "" {
			parts = append(parts, a)
		}
		switch cause {
		case classify.FindSPLIT:
			parts = append(parts, "cause: large hellos are lost (SPLIT)")
		case classify.FindPQLOST:
			parts = append(parts, "cause: hellos offering hybrid key exchange are lost (PQLOST)")
		default:
			parts = append(parts, "cause not determined")
		}
		return FindingRow{Detail: strings.Join(parts, "; ")}, true
	case classify.FindCLS:
		hs, ok := detail["hybrid_supported"].(bool)
		if !ok {
			return FindingRow{}, false
		}
		d := str("group")
		// POL carries the sentence on what the fix is; CLS states the fact.
		if hs {
			return FindingRow{Detail: d + "; the server supports hybrid key exchange"}, true
		}
		return FindingRow{Detail: d + "; the server does not support hybrid key exchange"}, true
	case classify.FindHRR:
		if str("policy") == string(policy.RetriesForPQ) {
			return FindingRow{Detail: "the server asks for the hybrid when a client offers it without a key"}, true
		}
	}
	return FindingRow{}, false
}

// Method is the report's method note.
type Method struct {
	Rule              string    `json:"rule"`
	MeasuredFrom      time.Time `json:"measured_from"`
	MeasuredTo        time.Time `json:"measured_to"`
	SourceAddrs       []string  `json:"source_addresses"`
	Regions           []string  `json:"regions"`
	ProbeVersion      string    `json:"probe_version"`
	ProbeSet          string    `json:"probe_set,omitempty"` // "r0.1" when P4 and the drop and draft tests ran
	GoVersion         string    `json:"go_version"`
	ClassifierVersion string    `json:"classifier_version"`
	TemplateVersion   string    `json:"template_version"`
	RootStore         string    `json:"root_store"` // Chromium commit
	NotMeasured       []string  `json:"not_measured"`
	Notes             []string  `json:"notes,omitempty"`
}

// Appendix lists every certificate on each path of a measured endpoint.
type Appendix struct {
	Host  string `json:"host"`
	Paths []Path `json:"paths"`
}

// Path is one certificate path.
type Path struct {
	Label string     `json:"label"` // e.g. "valid now and at 15 March 2027"
	Certs []CertLine `json:"certificates"`
}

// CertLine is one certificate.
type CertLine struct {
	Subject  string `json:"subject"`
	Issuer   string `json:"issuer"`
	KeyClass string `json:"key"`
	NotAfter string `json:"not_after"`
	SHA256   string `json:"sha256"`
	Fetched  bool   `json:"fetched,omitempty"`
}

// LineNote is a refused input line.
type LineNote struct {
	Line   int    `json:"line"`
	Input  string `json:"input"`
	Reason string `json:"reason"`
}

// StandardNotMeasured is what Stage 1 never measures.
var StandardNotMeasured = []string{
	"IPv6 addresses are recorded but not probed in this release.",
	"Only port 443 is measured.",
	"Names that do not resolve, and names whose every address is private or reserved, are not measured.",
	"Revocation is not checked, and Chrome's own path builder is not modelled: class D depends on it.",
}

// Finalise computes the summary and the suppliers' one-line summaries and
// requests from their endpoints, and sorts everything into report order:
// suppliers by their most urgent class, then by name; endpoints likewise.
func (r *Report) Finalise() {
	for _, p := range []*[]string{&r.Method.SourceAddrs, &r.Method.Regions, &r.Method.NotMeasured} {
		if *p == nil {
			*p = []string{}
		}
	}
	if r.Suppliers == nil {
		r.Suppliers = []Supplier{}
	}
	if r.Appendix == nil {
		r.Appendix = []Appendix{}
	}
	s := Summary{ByClass: map[string]int{"A": 0, "B": 0, "C": 0, "D": 0, "E": 0}, Suppliers: len(r.Suppliers)}
	for i := range r.Suppliers {
		sp := &r.Suppliers[i]
		sort.SliceStable(sp.Endpoints, func(a, b int) bool {
			pa, pb := rowPriority(sp.Endpoints[a]), rowPriority(sp.Endpoints[b])
			if pa != pb {
				return pa > pb
			}
			return sp.Endpoints[a].Host < sp.Endpoints[b].Host
		})
		counts := map[string]int{}
		hybrid := 0
		for _, e := range sp.Endpoints {
			s.Endpoints++
			switch e.Status {
			case classify.StatusReview:
				s.Review++
				counts["review"]++
			case classify.StatusNotMeasured:
				s.NotMeasured++
				counts["not_measured"]++
			default:
				s.ByClass[e.Class]++
				counts[e.Class]++
			}
			for _, f := range e.Findings {
				if f.Code == classify.FindHYB {
					hybrid++
					s.Hybrid++
				}
			}
		}
		sp.OneLine = oneLine(len(sp.Endpoints), counts, hybrid)
		sp.Ask = asks(counts)
	}
	sort.SliceStable(r.Suppliers, func(a, b int) bool {
		pa, pb := supplierPriority(r.Suppliers[a]), supplierPriority(r.Suppliers[b])
		if pa != pb {
			return pa > pb
		}
		return r.Suppliers[a].Domain < r.Suppliers[b].Domain
	})
	r.Summary = s
}

func rowPriority(e EndpointRow) int {
	switch e.Status {
	case classify.StatusReview:
		return 10
	case classify.StatusNotMeasured:
		return 0
	}
	if e.Class == "" {
		return 0
	}
	return classify.Class(e.Class[0]).Priority()
}

func supplierPriority(s Supplier) int {
	best := 0
	for _, e := range s.Endpoints {
		if p := rowPriority(e); p > best {
			best = p
		}
	}
	return best
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("%d %s", n, one)
	}
	return fmt.Sprintf("%d %s", n, many)
}

// oneLine is the supplier's summary, e.g. "4 endpoints: 1 expected to warn
// from 15 March; 2 hybrid".
func oneLine(n int, counts map[string]int, hybrid int) string {
	var parts []string
	if c := counts["B"]; c > 0 {
		parts = append(parts, fmt.Sprintf("%d expected to warn from 15 March", c))
	}
	if c := counts["D"]; c > 0 {
		parts = append(parts, fmt.Sprintf("%d depend on the path browsers build", c))
	}
	if c := counts["C"]; c > 0 {
		parts = append(parts, fmt.Sprintf("%d need a replacement without a P-256 CA", c))
	}
	if c := counts["review"]; c > 0 {
		parts = append(parts, fmt.Sprintf("%d under review", c))
	}
	if c := counts["E"]; c > 0 {
		parts = append(parts, fmt.Sprintf("%d with no valid path today", c))
	}
	if c := counts["not_measured"]; c > 0 {
		parts = append(parts, fmt.Sprintf("%d not measured", c))
	}
	if len(parts) == 0 && counts["A"] > 0 {
		parts = append(parts, "all meet the 15 March rule")
	}
	if hybrid > 0 {
		parts = append(parts, fmt.Sprintf("%d hybrid", hybrid))
	}
	head := plural(n, "endpoint", "endpoints")
	if len(parts) == 0 {
		return head
	}
	return head + ": " + strings.Join(parts, "; ")
}

// asks builds "what to ask the supplier" from the class wording, most urgent
// first.
func asks(counts map[string]int) []string {
	var out []string
	for _, c := range []classify.Class{classify.ClassB, classify.ClassD, classify.ClassC} {
		if counts[c.String()] > 0 {
			w := classify.Wording(c, "")
			if i := strings.Index(w, "Ask the supplier"); i >= 0 {
				out = append(out, fmt.Sprintf("%s (%s): %s", plural(counts[c.String()], "endpoint", "endpoints"), c, w[i:]))
			}
		}
	}
	return out
}

// FormatFinding renders a finding's detail for people.
func FormatFinding(code string, detail map[string]any) FindingRow {
	info := classify.Findings[code]
	row := FindingRow{Code: code, Title: info.Title, Informational: info.Informational}
	if r, ok := formatStage2(code, detail); ok {
		r.Code, r.Title, r.Informational = row.Code, row.Title, row.Informational
		return r
	}
	var parts []string
	keys := make([]string, 0, len(detail))
	for k := range detail {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		v := detail[k]
		switch x := v.(type) {
		case []any:
			var ss []string
			for _, e := range x {
				ss = append(ss, fmt.Sprint(e))
			}
			v = strings.Join(ss, ", ")
		case []string:
			v = strings.Join(x, ", ")
		}
		parts = append(parts, fmt.Sprintf("%s: %v", strings.ReplaceAll(k, "_", " "), v))
	}
	if len(keys) == 1 { // a single value needs no label: "Classical only: x25519"
		parts = []string{strings.TrimPrefix(parts[0], strings.ReplaceAll(keys[0], "_", " ")+": ")}
	}
	row.Detail = strings.Join(parts, "; ")
	return row
}
