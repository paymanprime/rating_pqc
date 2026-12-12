// Package pqcmm records an assessment under the PKI Consortium's PQC
// Maturity Model (Stage 4 plan, "Validated modules and maturity reports").
// The signer enters what the report states; this package decides whether it
// is E4 evidence for bank item X2. A report must name the assessor, the date
// and the scope, and state a level from 0 ("None") to 5 ("Optimized"). Only
// an independent assessment (the model's option B) can be E4: a vendor's
// self-assessment (option A) counts at most as E2, graded by the signer. The
// model's own conditions are applied as warning signs: the report must cover
// the product as named and shipped, with no part excluded, and a
// certification such as FIPS 140-3 or Common Criteria meets no level by
// itself.
package pqcmm

import (
	"fmt"
	"strings"
	"time"
)

// Verifier names this verifier and its version in stored results.
const Verifier = "pqcmm/1"

// Levels are the model's level names.
var Levels = [...]string{"None", "Initial", "Foundational", "Advanced", "Managed", "Optimized"}

// Report is what the signer reads from the assessment report.
type Report struct {
	Assessor        string    `json:"assessor"`
	Independent     bool      `json:"independent"` // option B: a third party assessed
	Date            time.Time `json:"date"`
	Scope           string    `json:"scope"`                 // the product or service, as named in the report
	Product         string    `json:"product"`               // the supplier's product as we know it
	Exclusions      bool      `json:"exclusions"`            // the report excludes part of the product
	Level           int       `json:"level"`                 // 0 to 5
	CertificateOnly bool      `json:"certificate_only"`      // the level rests on a certification alone
	Certificate     string    `json:"certificate,omitempty"` // the PKI Consortium certificate, for option B
}

// Finding is one thing the check found.
type Finding struct {
	Kind   string `json:"kind"` // problem, warning, info
	Detail string `json:"detail"`
}

// Result is the decision on one report.
type Result struct {
	Level    int
	Findings []Finding
	E4       bool
}

// MaxAge is how old a report may be when it is recorded; freshness then
// decays as for any third-party evidence.
const MaxAge = 3 * 365 * 24 * time.Hour

// Check applies the model's conditions. now is the recording date.
func Check(r Report, now time.Time) Result {
	res := Result{Level: r.Level}
	add := func(kind, f string, a ...any) {
		res.Findings = append(res.Findings, Finding{kind, fmt.Sprintf(f, a...)})
	}
	if strings.TrimSpace(r.Assessor) == "" {
		add("problem", "the report does not name the assessor")
	}
	if r.Date.IsZero() {
		add("problem", "the report is not dated")
	} else if r.Date.After(now.Add(24 * time.Hour)) {
		add("problem", "the report is dated in the future")
	} else if now.Sub(r.Date) > MaxAge {
		add("problem", "the report is more than three years old")
	}
	if strings.TrimSpace(r.Scope) == "" {
		add("problem", "the report does not state its scope")
	}
	if r.Level < 0 || r.Level >= len(Levels) {
		add("problem", "level %d is not a level of the model (0 to 5)", r.Level)
	} else {
		add("info", "level %d, %q", r.Level, Levels[r.Level])
	}
	if !r.Independent {
		add("problem", "a self-assessment (option A) counts at most as E2: the signer grades it")
	}
	if r.Exclusions {
		add("warning", "the report excludes part of the product; the model requires the product as shipped, with no part excluded")
	}
	if r.CertificateOnly {
		add("warning", "the level rests on a certification alone, which meets no level of the model")
	}
	if p, s := fold(r.Product), fold(r.Scope); p != "" && s != "" && !strings.Contains(s, p) {
		add("warning", "the scope %q does not name the product %q", r.Scope, r.Product)
	}
	res.E4 = true
	for _, f := range res.Findings {
		if f.Kind == "problem" || f.Kind == "warning" {
			res.E4 = false
		}
	}
	return res
}

func fold(s string) string { return strings.Join(strings.Fields(strings.ToLower(s)), " ") }
