package report

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/probe/policy"
)

// Hostile strings from T-14: HTML, Typst markup, a CSV formula and newlines.
const (
	evilHTML  = `<script>alert(1)</script><img src=x onerror=alert(2)>`
	evilTypst = `#panic("owned") *bold* $x^2$ = Heading #import "@preview/x:1.0.0"`
	evilCSV   = `=HYPERLINK("http://evil.example/","click")`
	evilLines = "line one\r\nline two\nline three"
)

func sample() *Report {
	t0 := time.Date(2026, 12, 18, 9, 5, 0, 0, time.UTC)
	r := &Report{CheckID: "6f1c2a90-1b2c-4d3e-8f00-123456789abc", GeneratedAt: t0.Add(40 * time.Minute),
		Method: Method{Rule: "Chrome's P-256 CA rule", MeasuredFrom: t0, MeasuredTo: t0.Add(30 * time.Minute),
			SourceAddrs: []string{"203.0.113.10", "203.0.113.20"}, Regions: []string{"us-east-1", "eu-west-2"},
			ProbeVersion: "prober-1.0.0", GoVersion: "go1.27.5", ClassifierVersion: classify.Version, TemplateVersion: TemplateVersion,
			RootStore: "0123456789abcdef0123456789abcdef01234567", NotMeasured: StandardNotMeasured,
			Notes: []string{"bank-supplier.example: certificate search used the fast path (14 standard names)"}},
		NotChecked: []LineNote{{Line: 7, Input: evilHTML, Reason: "IP addresses are not accepted"}}}
	r.Suppliers = []Supplier{
		{Domain: "acme.example", Endpoints: []EndpointRow{
			{Host: "api.acme.example", Status: "measured", Class: "A", Headline: classify.Headline('A'), Wording: classify.Wording('A', ""),
				CAOwner: evilTypst, CertExpiry: "2027-06-01", Group: "X25519MLKEM768", Addresses: []string{"45.33.10.10"},
				Findings: []FindingRow{FormatFinding("HYB", map[string]any{"group": "X25519MLKEM768"})}},
			{Host: "www.acme.example", Status: "measured", Class: "B", Headline: classify.Headline('B'), Wording: classify.Wording('B', ""),
				CAOwner: evilCSV, CertExpiry: "2027-08-01", Group: "x25519", Edge: "cloudfront",
				Findings: []FindingRow{FormatFinding("CLS", map[string]any{"group": "x25519"}), FormatFinding("EDGE", map[string]any{"cdn": "cloudfront"})}},
		}},
		{Domain: "bank-supplier.example", Endpoints: []EndpointRow{
			{Host: "sso.bank-supplier.example", Status: "not_measured", Headline: "Not measured", Wording: classify.NotMeasuredText("connect_timeout")},
			{Host: "bank-supplier.example", Status: "measured", Class: "E", Headline: classify.Headline('E'), Wording: classify.Wording('E', classify.ReasonUntrusted), CAOwner: evilLines},
		}},
	}
	r.Appendix = []Appendix{{Host: "www.acme.example", Paths: []Path{{Label: "valid now and at 15 March 2027", Certs: []CertLine{
		{Subject: "CN=www.acme.example", KeyClass: "ecdsa-p384", NotAfter: "2027-08-01", SHA256: strings.Repeat("ab", 32)},
		{Subject: "CN=" + evilTypst + "," + evilHTML, KeyClass: "ecdsa-p256", NotAfter: "2030-01-01", SHA256: strings.Repeat("cd", 32), Fetched: true},
	}}}}}
	r.Finalise()
	return r
}

func typst(t *testing.T) PDFRenderer {
	p := os.Getenv("PQR_TYPST")
	if p == "" {
		p, _ = exec.LookPath("typst")
	}
	if p == "" {
		if os.Getenv("PQR_REQUIRE_TYPST") != "" {
			t.Fatal("PQR_TYPST is not set")
		}
		t.Skip("no typst binary; set PQR_TYPST")
	}
	return PDFRenderer{Typst: p}
}

func TestFinalise(t *testing.T) {
	r := sample()
	if r.Summary.Endpoints != 4 || r.Summary.ByClass["B"] != 1 || r.Summary.NotMeasured != 1 || r.Summary.Hybrid != 1 {
		t.Fatalf("%+v", r.Summary)
	}
	if r.Suppliers[0].Domain != "acme.example" || r.Suppliers[0].Endpoints[0].Class != "B" {
		t.Error("most urgent supplier and endpoint not first")
	}
	if got := r.Suppliers[0].OneLine; got != "2 endpoints: 1 expected to warn from 15 March; 1 hybrid" {
		t.Errorf("one line: %q", got)
	}
	if len(r.Suppliers[0].Ask) != 1 || !strings.Contains(r.Suppliers[0].Ask[0], "written reissue date") {
		t.Errorf("ask: %v", r.Suppliers[0].Ask)
	}
}

// TestInjection is T-14 for HTML, CSV and JSON; TestPDF covers the PDF.
func TestInjection(t *testing.T) {
	r := sample()
	f, err := RenderNoPDF(r)
	if err != nil {
		t.Fatal(err)
	}
	html := string(f.HTML)
	if strings.Contains(html, "<script") || strings.Contains(html, "<img") || strings.Contains(html, "onerror=alert") && !strings.Contains(html, "&lt;img") {
		t.Fatal("HTML contains live markup from a value")
	}
	if !strings.Contains(html, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Error("escaped value not shown")
	}
	rows, err := csv.NewReader(bytes.NewReader(f.CSV)).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("%d CSV rows", len(rows))
	}
	for _, row := range rows {
		if len(row) != len(CSVHeader) {
			t.Fatalf("CSV row with %d cells", len(row))
		}
		for _, c := range row {
			if c != "" && strings.ContainsRune("=+-@\t\r", rune(c[0])) {
				t.Errorf("CSV cell %q would run as a formula", c)
			}
		}
	}
	if !strings.Contains(string(f.CSV), "'=HYPERLINK") || !strings.Contains(string(f.CSV), "\"line one\r\nline two") {
		t.Error("formula not neutralised or newline not quoted")
	}
	var back Report
	if err := json.Unmarshal(f.JSON, &back); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range back.Suppliers[1].Endpoints {
		found = found || e.CAOwner == evilLines
	}
	if !found {
		t.Fatal("JSON round trip lost a value")
	}
}

// TestPDF: the PDF renders with the pinned Typst, shows hostile strings as
// text, and agrees with the CSV and HTML on every endpoint's class (T-10, T-14).
func TestPDF(t *testing.T) {
	p := typst(t)
	r := sample()
	f, err := Render(context.Background(), r, p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(f.PDF, []byte("%PDF-")) {
		t.Fatal("not a PDF")
	}
	if f.Manifest[NamePDF] != sum(f.PDF) || f.Manifest[NameHTML] != sum(f.HTML) || !strings.Contains(string(f.HTML), sum(f.PDF)) {
		t.Fatal("manifest does not match the files")
	}
	text := pdfText(t, f.PDF)
	for _, want := range []string{"api.acme.example", "www.acme.example", "sso.bank-supplier.example", `#panic("owned")`, "=HYPERLINK", "Expected to warn"} {
		if !strings.Contains(text, want) {
			t.Errorf("PDF text lacks %q", want)
		}
	}
	if strings.Contains(text, "owned\n") && !strings.Contains(text, `#panic`) {
		t.Error("Typst evaluated a value")
	}
}

func pdfText(t *testing.T, pdf []byte) string {
	path, err := exec.LookPath("pdftotext")
	if err != nil {
		t.Skip("no pdftotext")
	}
	cmd := exec.Command(path, "-raw", "-", "-")
	cmd.Stdin = bytes.NewReader(pdf)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return strings.Join(strings.Fields(string(out)), " ")
}

func TestEmailsNameNoSupplier(t *testing.T) {
	r := sample()
	for _, e := range []Email{VerificationEmail("https://pqr.example", "tok", 3), ReportEmail("https://pqr.example/", "tok", 2, 4), ApologyEmail("https://pqr.example")} {
		for _, s := range r.Suppliers {
			if strings.Contains(e.Text+e.Subject, s.Domain) {
				t.Errorf("email names %s", s.Domain)
			}
		}
		if !strings.Contains(e.Text, "https://pqr.example/") {
			t.Errorf("no link: %q", e.Text)
		}
	}
}

// FuzzCSV: whatever a supplier's certificates or names contain, the CSV keeps
// its shape and no cell can run as a formula.
func FuzzCSV(f *testing.F) {
	f.Add("=1+1", "a\r\nb", "@SUM(A1)", "+x", "-y", "\tz")
	f.Fuzz(func(t *testing.T, a, b, c, d, e, g string) {
		r := &Report{Suppliers: []Supplier{{Domain: a, Endpoints: []EndpointRow{{Host: b, CAOwner: c, Headline: d, Wording: e, Group: g, Addresses: []string{a, b}}}}}}
		out, err := CSV(r)
		if err != nil {
			return
		}
		rows, err := csv.NewReader(bytes.NewReader(out)).ReadAll()
		if err != nil {
			if strings.ContainsRune(a+b+c+d+e+g, '\r') || !utf8.ValidString(a+b+c+d+e+g) {
				return // carriage returns and invalid UTF-8 are not round-tripped by encoding/csv
			}
			t.Fatalf("CSV does not parse: %v", err)
		}
		if len(rows) != 2 || len(rows[1]) != len(CSVHeader) {
			t.Fatalf("shape changed: %d rows", len(rows))
		}
		for _, cell := range rows[1] {
			if cell != "" && strings.ContainsRune("=+-@\t", rune(cell[0])) {
				t.Fatalf("cell %q could run as a formula", cell)
			}
		}
	})
}

// sampleR01 is the sample with a supplier on R0.1's probe set: every P4
// class, the drop and draft findings, and the detail R0.1 adds to PQF, CLS
// and HRR (U-11).
func sampleR01() *Report {
	r := sample()
	r.Method.ProbeSet, r.Method.ProbeVersion = "r0.1", "prober-2.0.0"
	pol := func(c policy.Class) FindingRow { return FormatFinding("POL", map[string]any{"class": string(c)}) }
	a := func(host string, group string, f ...FindingRow) EndpointRow {
		return EndpointRow{Host: host, Status: "measured", Class: "A", Headline: classify.Headline('A'), Wording: classify.Wording('A', ""),
			CertExpiry: "2027-09-01", Group: group, Findings: f}
	}
	r.Suppliers = append(r.Suppliers, Supplier{Domain: "r01.example", Endpoints: []EndpointRow{
		a("required.r01.example", "X25519MLKEM768", FormatFinding("HYB", map[string]any{"group": "X25519MLKEM768"}), pol(policy.Required)),
		a("retries.r01.example", "X25519MLKEM768", FormatFinding("HYB", map[string]any{"group": "X25519MLKEM768"}), pol(policy.RetriesForPQ),
			FormatFinding("HRR", map[string]any{"policy": string(policy.RetriesForPQ)})),
		a("prefers.r01.example", "X25519MLKEM768", FormatFinding("HYB", map[string]any{"group": "X25519MLKEM768"}), pol(policy.PrefersPQ)),
		a("client.r01.example", "X25519MLKEM768", FormatFinding("HYB", map[string]any{"group": "X25519MLKEM768"}), pol(policy.ClientLed)),
		a("classical-first.r01.example", "x25519", FormatFinding("CLS", map[string]any{"group": "x25519", "hybrid_supported": true}), pol(policy.ClassicalFirst)),
		a("no-hybrid.r01.example", "x25519", FormatFinding("CLS", map[string]any{"group": "x25519", "hybrid_supported": false}), pol(policy.NoHybrid),
			FormatFinding("DRAFT", nil)),
		a("split.r01.example", "x25519", FormatFinding("PQF", map[string]any{"regions": []any{"eu-west-2", "us-east-1"}, "cause": "SPLIT"}), FormatFinding("SPLIT", nil)),
		a("pqlost.r01.example", "x25519", FormatFinding("PQF", map[string]any{"regions": []any{"eu-west-2", "us-east-1"}, "cause": "PQLOST"}), FormatFinding("PQLOST", nil)),
		a("unknown.r01.example", "x25519", FormatFinding("PQF", map[string]any{"regions": []any{"eu-west-2", "us-east-1"}, "cause": "undetermined"})),
	}})
	r.Finalise()
	return r
}

// TestStage2Wording is U-11: each new code and each P4 class renders with
// its approved sentence, and no wording claims more than observed behaviour.
func TestStage2Wording(t *testing.T) {
	r := sampleR01()
	html, err := HTML(r)
	if err != nil {
		t.Fatal(err)
	}
	page := string(html)
	for _, c := range []policy.Class{policy.Required, policy.RetriesForPQ, policy.PrefersPQ, policy.ClientLed, policy.ClassicalFirst, policy.NoHybrid} {
		for _, want := range []string{classify.PolicyHeadline(c), classify.PolicyWording(c)} {
			if !strings.Contains(page, htmlEscape(want)) {
				t.Errorf("%s: %q missing", c, want)
			}
		}
	}
	for _, want := range []string{classify.SplitWording, classify.PQLostWording, classify.DraftWording, "cause: large hellos are lost (SPLIT)",
		"cause: hellos offering hybrid key exchange are lost (PQLOST)", "cause not determined", "the server supports hybrid key exchange", "each closed after the server",
		"the server asks for the hybrid when a client offers it without a key"} {
		if !strings.Contains(page, htmlEscape(want)) {
			t.Errorf("%q missing", want)
		}
	}
	for _, banned := range []string{"vulnerab", "non-compliant", "noncompliant", "insecure"} {
		if strings.Contains(strings.ToLower(page), banned) {
			t.Errorf("the report says %q", banned)
		}
	}
	files, err := Render(context.Background(), r, typst(t))
	if err != nil {
		t.Fatalf("rendering with R0.1's findings: %v", err)
	}
	if len(files.PDF) == 0 {
		t.Fatal("no PDF")
	}
}

func htmlEscape(s string) string {
	return strings.NewReplacer("'", "&#39;", `"`, "&#34;", "&", "&amp;").Replace(s)
}

// TestWriteSample writes the sample report for review (U-11) when
// PQR_SAMPLE_OUT names a directory: go test -run TestWriteSample ./report.
func TestWriteSample(t *testing.T) {
	dir := os.Getenv("PQR_SAMPLE_OUT")
	if dir == "" {
		t.Skip("set PQR_SAMPLE_OUT to write the sample report")
	}
	r := sampleR01()
	files, err := Render(context.Background(), r, typst(t))
	if err != nil {
		t.Fatal(err)
	}
	for ext, b := range map[string][]byte{".html": files.HTML, ".pdf": files.PDF, ".csv": files.CSV, ".json": files.JSON} {
		if err := os.WriteFile(dir+"/sample-report"+ext, b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}
