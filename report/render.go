package report

import (
	"bytes"
	"context"
	"crypto/sha256"
	"embed"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
)

//go:embed assets/report.html.tmpl assets/report.css assets/report.typ assets/fonts
var assets embed.FS

// CSS is the stylesheet the web application serves at /static/report.css.
func CSS() []byte {
	b, _ := assets.ReadFile("assets/report.css")
	return b
}

// Files are a rendered report.
type Files struct {
	HTML, CSV, JSON, PDF []byte
	// Manifest maps each file name to its hex SHA-256.
	Manifest map[string]string
}

// File names in the reports bucket, under reports/<check ID>/.
const (
	NameHTML     = "report.html"
	NameCSV      = "report.csv"
	NameJSON     = "report.json"
	NamePDF      = "report.pdf"
	NameManifest = "manifest.json"
)

func sum(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Render produces every file. The PDF is rendered from the JSON file itself,
// so the two cannot disagree; the HTML page lists the hashes of the others.
func Render(ctx context.Context, r *Report, pdf PDFRenderer) (Files, error) {
	var f Files
	var err error
	if f.JSON, err = JSON(r); err != nil {
		return f, err
	}
	if f.CSV, err = CSV(r); err != nil {
		return f, err
	}
	if f.PDF, err = pdf.Render(ctx, f.JSON); err != nil {
		return f, fmt.Errorf("pdf: %w", err)
	}
	r.Manifest = map[string]string{NameCSV: sum(f.CSV), NameJSON: sum(f.JSON), NamePDF: sum(f.PDF)}
	if f.HTML, err = HTML(r); err != nil {
		return f, err
	}
	f.Manifest = map[string]string{NameHTML: sum(f.HTML)}
	for k, v := range r.Manifest {
		f.Manifest[k] = v
	}
	return f, nil
}

// ManifestJSON encodes the manifest with sorted keys.
func (f Files) ManifestJSON() []byte {
	b, _ := json.MarshalIndent(f.Manifest, "", "  ")
	return b
}

var funcs = template.FuncMap{
	"date":     func(t time.Time) string { return t.UTC().Format("2 January 2006") },
	"datetime": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04") },
	"join":     strings.Join,
	"wording":  func(c string) string { return classify.Wording(classify.Class(c[0]), "") },
}

var htmlTmpl = template.Must(template.New("report.html.tmpl").Funcs(funcs).ParseFS(assets, "assets/report.html.tmpl"))

// HTML renders the report page. html/template escapes every value by
// context; no value is ever marked safe.
func HTML(r *Report) ([]byte, error) {
	var b bytes.Buffer
	if err := htmlTmpl.Execute(&b, r); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// JSON renders the report model.
func JSON(r *Report) ([]byte, error) {
	return json.MarshalIndent(r, "", "  ")
}

// CSVHeader is the CSV's first row.
var CSVHeader = []string{"supplier", "host", "status", "class", "headline", "ca_owner", "cert_expiry", "key_exchange", "edge", "findings", "addresses", "wording"}

// csvCell keeps a spreadsheet from reading a cell as a formula: a cell that
// starts with = + - @, a tab or a carriage return gets a leading apostrophe.
func csvCell(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// CSV renders one row per endpoint, RFC 4180 (CRLF line ends, quoted fields).
func CSV(r *Report) ([]byte, error) {
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	w.UseCRLF = true
	if err := w.Write(CSVHeader); err != nil {
		return nil, err
	}
	for _, s := range r.Suppliers {
		for _, e := range s.Endpoints {
			var codes []string
			for _, f := range e.Findings {
				codes = append(codes, f.Code)
			}
			row := []string{s.Domain, e.Host, e.Status, e.Class, e.Headline, e.CAOwner, e.CertExpiry, e.Group, e.Edge,
				strings.Join(codes, " "), strings.Join(e.Addresses, " "), e.Wording}
			for i := range row {
				row[i] = csvCell(row[i])
			}
			if err := w.Write(row); err != nil {
				return nil, err
			}
		}
	}
	w.Flush()
	return b.Bytes(), w.Error()
}

// PDFRenderer runs the pinned Typst compiler.
type PDFRenderer struct {
	Typst   string        // path to the typst binary
	Timeout time.Duration // default 30 s
}

// ErrNoTypst means no Typst binary is configured.
var ErrNoTypst = errors.New("report: no typst binary")

// Render compiles the PDF from the report's JSON in a fresh directory, with
// only the vendored fonts, no system fonts, no package cache and no network.
func (p PDFRenderer) Render(ctx context.Context, reportJSON []byte) ([]byte, error) {
	typ, err := assets.ReadFile("assets/report.typ")
	if err != nil {
		return nil, err
	}
	return p.RenderTemplate(ctx, typ, "report.json", reportJSON, nil)
}

// RenderTemplate compiles another Typst template (such as the regulator
// pack's) the same way: the template reads data under dataName, and inputs
// are passed with --input. Keys and values are restricted, as they reach
// the command line.
func (p PDFRenderer) RenderTemplate(ctx context.Context, typ []byte, dataName string, data []byte, inputs map[string]string) ([]byte, error) {
	if p.Typst == "" {
		return nil, ErrNoTypst
	}
	if !safeName.MatchString(dataName) {
		return nil, fmt.Errorf("report: data name %q", dataName)
	}
	timeout := p.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	dir, err := os.MkdirTemp("", "pqr-pdf-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	if err := os.MkdirAll(filepath.Join(dir, "fonts"), 0o700); err != nil {
		return nil, err
	}
	err = fs.WalkDir(assets, "assets/fonts", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := assets.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, "fonts", filepath.Base(path)), b, 0o600)
	})
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, "main.typ"), typ, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(filepath.Join(dir, dataName), data, 0o600); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out := filepath.Join(dir, "out.pdf")
	args := []string{"compile", "--root", dir, "--font-path", filepath.Join(dir, "fonts"), "--ignore-system-fonts", "--creation-timestamp", "0"}
	keys := make([]string, 0, len(inputs))
	for k := range inputs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if !safeName.MatchString(k) || !safeName.MatchString(inputs[k]) {
			return nil, fmt.Errorf("report: input %q", k)
		}
		args = append(args, "--input", k+"="+inputs[k])
	}
	args = append(args, filepath.Join(dir, "main.typ"), out)
	cmd := exec.CommandContext(ctx, p.Typst, args...)
	cmd.Dir = dir
	cmd.Env = []string{"HOME=" + dir, "TYPST_PACKAGE_PATH=" + filepath.Join(dir, "none"), "TYPST_PACKAGE_CACHE_PATH=" + filepath.Join(dir, "none"),
		"XDG_CACHE_HOME=" + dir, "XDG_DATA_HOME=" + dir}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("typst ran past %v", timeout)
		}
		msg := stderr.String()
		if len(msg) > 2000 {
			msg = msg[:2000]
		}
		return nil, fmt.Errorf("typst: %v: %s", err, msg)
	}
	return os.ReadFile(out)
}

var safeName = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,40}$`)

// ---------------------------------------------------------------- emails

// Email is a plain-text message. None of them names a supplier.
type Email struct {
	Subject string
	Text    string
}

// VerificationEmail asks the requester to confirm the check.
func VerificationEmail(baseURL, token string, names int) Email {
	return Email{
		Subject: "Confirm your post-quantum readiness check",
		Text: fmt.Sprintf(`Someone, probably you, asked for a post-quantum readiness check of %s, using this email address.

Nothing is measured until you confirm. To start the check, open this link and press the button on the page:

%s/verify/%s

The link works once and expires in 24 hours. If you did not ask for this, ignore this email; nothing will happen and the request is deleted after 30 days.
`, plural(names, "name", "names"), strings.TrimSuffix(baseURL, "/"), token),
	}
}

// ReportEmail tells the requester the report is ready.
func ReportEmail(baseURL, token string, suppliers, endpoints int) Email {
	return Email{
		Subject: "Your post-quantum readiness report is ready",
		Text: fmt.Sprintf(`Your report covers %s at %s.

Read it here (the link works for seven days):

%s/r/%s

The page also offers the report as PDF, CSV and JSON. Every input and result is deleted 30 days after the check was submitted.
`, plural(endpoints, "endpoint", "endpoints"), plural(suppliers, "supplier", "suppliers"), strings.TrimSuffix(baseURL, "/"), token),
	}
}

// ApologyEmail tells the requester a check failed.
func ApologyEmail(baseURL string) Email {
	return Email{
		Subject: "Your post-quantum readiness check could not be completed",
		Text: fmt.Sprintf(`We are sorry: your check could not be completed, and the failure was ours. We have been alerted.

You can submit the check again here:

%s/

Your request is deleted 30 days after it was submitted.
`, strings.TrimSuffix(baseURL, "/")),
	}
}

// SortedManifest returns manifest entries in name order.
func SortedManifest(m map[string]string) [][2]string {
	var out [][2]string
	for k, v := range m {
		out = append(out, [2]string{k, v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i][0] < out[j][0] })
	return out
}

// RenderNoPDF produces the HTML, CSV and JSON files without the PDF, the
// first item in the plan's cut order.
func RenderNoPDF(r *Report) (Files, error) {
	var f Files
	var err error
	if f.JSON, err = JSON(r); err != nil {
		return f, err
	}
	if f.CSV, err = CSV(r); err != nil {
		return f, err
	}
	r.Manifest = map[string]string{NameCSV: sum(f.CSV), NameJSON: sum(f.JSON)}
	if f.HTML, err = HTML(r); err != nil {
		return f, err
	}
	f.Manifest = map[string]string{NameHTML: sum(f.HTML), NameCSV: r.Manifest[NameCSV], NameJSON: r.Manifest[NameJSON]}
	return f, nil
}
