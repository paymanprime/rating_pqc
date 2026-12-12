// Package convert turns a supplier's upload into page images and text in
// the sandbox account (Stage 3 plan, "Uploads"). It identifies a file by its
// content, never its name; renders PDFs with Poppler's pdftoppm and
// pdftotext, each run in a child process under time, memory, file-size and
// open-file limits; and re-encodes images through Go's decoders, which
// strips metadata and anything appended. Plain text and JSON, such as a CBOM
// or a configuration export (Stage 4), are checked to be UTF-8 without
// control characters and passed on unchanged for the verifiers, which parse
// them with bounded, memory-safe readers. Word, Excel and PowerPoint files
// are converted to PDF by LibreOffice, with macros off (office.go), where the
// sandbox has it; elsewhere they wait in quarantine (needs-pdf). Anything
// else is refused.
package convert

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	_ "image/gif" // decoders for uploads
	_ "image/jpeg"
	"image/png"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

// Types identified by content.
const (
	PDF    = "application/pdf"
	PNG    = "image/png"
	JPEG   = "image/jpeg"
	GIF    = "image/gif"
	Office = "application/x-office" // OOXML (docx, xlsx, pptx) or the older compound format
	Text   = "text/plain"           // UTF-8 text: a configuration export
	JSON   = "application/json"     // UTF-8 JSON: a CBOM
	Other  = "application/octet-stream"
)

// MaxStructured bounds a text or JSON upload.
const MaxStructured = 1 << 20

// textType names UTF-8 text with no control characters other than tab, CR
// and LF (a byte-order mark is allowed): JSON if it is one JSON value,
// otherwise plain text. Anything else is "".
func textType(b []byte) string {
	b = bytes.TrimPrefix(b, []byte("\xEF\xBB\xBF"))
	if len(b) == 0 || !utf8.Valid(b) {
		return ""
	}
	for _, r := range string(b) {
		if (r < 0x20 && r != '\t' && r != '\n' && r != '\r') || r == 0x7F || (r >= 0x80 && r < 0xA0) {
			return ""
		}
	}
	if t := bytes.TrimSpace(b); len(t) > 0 && (t[0] == '{' || t[0] == '[') && json.Valid(t) {
		return JSON
	}
	return Text
}

// States reported back to the application (pqr.artefact.state).
const (
	Converted = "converted"
	Rejected  = "rejected"
	NeedsPDF  = "needs-pdf"
)

// Identify names a file's type from its first bytes.
func Identify(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("%PDF-")):
		return PDF
	case bytes.HasPrefix(b, []byte("\x89PNG\r\n\x1a\n")):
		return PNG
	case bytes.HasPrefix(b, []byte{0xFF, 0xD8, 0xFF}):
		return JPEG
	case bytes.HasPrefix(b, []byte("GIF87a")), bytes.HasPrefix(b, []byte("GIF89a")):
		return GIF
	case bytes.HasPrefix(b, []byte("PK\x03\x04")) && officeZip(b):
		return Office
	case bytes.HasPrefix(b, []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1}):
		return Office
	}
	if t := textType(b); t != "" {
		return t
	}
	return Other
}

// officeZip reports a ZIP whose entries name an OOXML part. Only the local
// file headers' names are read; nothing is decompressed.
func officeZip(b []byte) bool {
	return bytes.Contains(b, []byte("[Content_Types].xml")) &&
		(bytes.Contains(b, []byte("word/")) || bytes.Contains(b, []byte("xl/")) || bytes.Contains(b, []byte("ppt/")))
}

// Options bound one conversion.
type Options struct {
	PDFToPPM, PDFToText, PDFInfo string   // tool paths; default from PATH
	Soffice                      string   // LibreOffice; empty leaves Office files waiting for a PDF (needs-pdf)
	OfficeMemoryBytes            uint64   // LibreOffice's address-space limit; default 3 GiB
	Limiter                      []string // argv prefix that runs a tool under limits; default: this binary's "limit" mode
	MaxBytes                     int64
	MaxPages                     int
	DPI                          int
	MaxPixels                    int // per page or image
	Timeout                      time.Duration
	MemoryBytes                  uint64
	CPUSeconds                   uint64
	TextBytes                    int // per page
	TempDir                      string
}

// Defaults are the production limits.
var Defaults = Options{MaxBytes: 25 << 20, MaxPages: 200, DPI: 110, MaxPixels: 40_000_000, Timeout: 3 * time.Minute,
	MemoryBytes: 1 << 30, CPUSeconds: 120, TextBytes: 100 << 10}

func (o Options) with() Options {
	d := Defaults
	if o.MaxBytes == 0 {
		o.MaxBytes = d.MaxBytes
	}
	if o.MaxPages == 0 {
		o.MaxPages = d.MaxPages
	}
	if o.DPI == 0 {
		o.DPI = d.DPI
	}
	if o.MaxPixels == 0 {
		o.MaxPixels = d.MaxPixels
	}
	if o.Timeout == 0 {
		o.Timeout = d.Timeout
	}
	if o.MemoryBytes == 0 {
		o.MemoryBytes = d.MemoryBytes
	}
	if o.CPUSeconds == 0 {
		o.CPUSeconds = d.CPUSeconds
	}
	if o.TextBytes == 0 {
		o.TextBytes = d.TextBytes
	}
	if o.OfficeMemoryBytes == 0 {
		o.OfficeMemoryBytes = 3 << 30
	}
	for _, t := range []*string{&o.PDFToPPM, &o.PDFToText, &o.PDFInfo} {
		if *t == "" {
			switch t {
			case &o.PDFToPPM:
				*t = "pdftoppm"
			case &o.PDFToText:
				*t = "pdftotext"
			default:
				*t = "pdfinfo"
			}
		}
	}
	return o
}

// Page is one converted page.
type Page struct {
	PNG  []byte
	Text string
}

// Result is a conversion's outcome. Error is for the supplier and the log:
// it never contains the file's content.
type Result struct {
	State      string
	Type       string
	SHA256     string
	Size       int64
	Pages      []Page
	Structured []byte // text or JSON for the verifiers, unchanged
	Error      string
}

// Convert converts one upload. An error return means the conversion could
// not be attempted (a missing tool, a full disk) and should be retried; a
// file that is refused is a Result with State Rejected.
func Convert(ctx context.Context, data []byte, o Options) (Result, error) {
	o = o.with()
	sum := sha256.Sum256(data)
	r := Result{Type: Identify(data), SHA256: hex.EncodeToString(sum[:]), Size: int64(len(data))}
	if r.Size > o.MaxBytes {
		r.State, r.Error = Rejected, fmt.Sprintf("larger than %d MB", o.MaxBytes>>20)
		return r, nil
	}
	switch r.Type {
	case PDF:
		pages, msg, err := pdf(ctx, data, o)
		if err != nil {
			return r, err
		}
		if msg != "" {
			r.State, r.Error = Rejected, msg
			return r, nil
		}
		r.State, r.Pages = Converted, pages
	case PNG, JPEG, GIF:
		p, msg := picture(data, o)
		if msg != "" {
			r.State, r.Error = Rejected, msg
			return r, nil
		}
		r.State, r.Pages = Converted, []Page{p}
	case Text, JSON:
		if r.Size > MaxStructured {
			r.State, r.Error = Rejected, fmt.Sprintf("a text or JSON file may be at most %d MB", MaxStructured>>20)
			return r, nil
		}
		r.State, r.Structured = Converted, data
	case Office:
		if o.Soffice == "" {
			r.State, r.Error = NeedsPDF, "Word, Excel and PowerPoint files are not converted yet; upload a PDF"
			return r, nil
		}
		b, msg, err := office(ctx, data, o)
		if err != nil {
			return r, err
		}
		if msg == "" {
			var pages []Page
			if pages, msg, err = pdf(ctx, b, o); err != nil {
				return r, err
			}
			r.Pages = pages
		}
		if msg != "" {
			r.State, r.Error, r.Pages = Rejected, msg, nil
			return r, nil
		}
		r.State = Converted
	default:
		r.State, r.Error = Rejected, "not a PDF, PNG, JPEG, GIF, text or JSON file"
	}
	return r, nil
}

// picture re-encodes an image as PNG, after checking its size from the
// header alone, so a small file that decodes to a huge bitmap is refused
// before it is decoded.
func picture(data []byte, o Options) (Page, string) {
	cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
	if err != nil {
		return Page{}, "the image could not be read"
	}
	if cfg.Width <= 0 || cfg.Height <= 0 || cfg.Width*cfg.Height > o.MaxPixels {
		return Page{}, fmt.Sprintf("the image is %d by %d pixels; the limit is %d pixels", cfg.Width, cfg.Height, o.MaxPixels)
	}
	img, _, err := image.Decode(bytes.NewReader(data))
	if err != nil {
		return Page{}, "the image could not be read"
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return Page{}, "the image could not be re-encoded"
	}
	return Page{PNG: buf.Bytes()}, ""
}

// pdf renders a PDF. Each tool runs in its own limited child process on a
// private copy in a fresh directory, with an empty environment.
func pdf(ctx context.Context, data []byte, o Options) ([]Page, string, error) {
	dir, err := os.MkdirTemp(o.TempDir, "convert-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(dir)
	in := filepath.Join(dir, "in.pdf")
	if err := os.WriteFile(in, data, 0o400); err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()

	// Page sizes too: -l asks for one page past the limit, enough to refuse.
	info, err := run(ctx, o, dir, o.PDFInfo, "-f", "1", "-l", strconv.Itoa(o.MaxPages+1), in)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "the PDF took too long to read", nil
		}
		return nil, "the PDF could not be read" + encrypted(info), nil
	}
	n := 0
	for _, l := range strings.Split(string(info), "\n") {
		if v, ok := strings.CutPrefix(l, "Pages:"); ok {
			n, _ = strconv.Atoi(strings.TrimSpace(v))
		}
		if v, ok := strings.CutPrefix(l, "Encrypted:"); ok && strings.HasPrefix(strings.TrimSpace(v), "yes") && strings.Contains(v, "print:no") {
			return nil, "the PDF does not allow printing; upload a copy without that restriction", nil
		}
	}
	if n < 1 {
		return nil, "the PDF has no pages", nil
	}
	if n > o.MaxPages {
		return nil, fmt.Sprintf("the PDF has %d pages; the limit is %d", n, o.MaxPages), nil
	}
	// What each page should render to. A page too large to show is refused
	// before rendering; a rendered page of any other size means the renderer
	// gave up (Poppler writes a 1-by-1 image when it runs out of memory).
	want := pageSizes(string(info), n, o.DPI)
	for i, sz := range want {
		if sz[0] <= 0 || sz[1] <= 0 {
			return nil, fmt.Sprintf("the size of page %d could not be read", i+1), nil
		}
		if sz[0]*sz[1] > o.MaxPixels {
			return nil, fmt.Sprintf("page %d is too large to show", i+1), nil
		}
	}
	if _, err := run(ctx, o, dir, o.PDFToPPM, "-r", strconv.Itoa(o.DPI), "-png", "-l", strconv.Itoa(n), in, filepath.Join(dir, "p")); err != nil {
		if ctx.Err() != nil {
			return nil, "the PDF took too long to render", nil
		}
		return nil, "the PDF could not be rendered", nil
	}
	text, err := run(ctx, o, dir, o.PDFToText, "-layout", "-enc", "UTF-8", "-l", strconv.Itoa(n), in, "-")
	if err != nil {
		text = nil // pages without text are still pages
	}
	texts := strings.Split(string(text), "\f")

	names, err := filepath.Glob(filepath.Join(dir, "p-*.png"))
	if err != nil {
		return nil, "", err
	}
	sort.Slice(names, func(i, j int) bool { return pageNo(names[i]) < pageNo(names[j]) })
	if len(names) != n {
		return nil, fmt.Sprintf("the PDF rendered %d of %d pages", len(names), n), nil
	}
	pages := make([]Page, 0, n)
	for i, name := range names {
		b, err := os.ReadFile(name)
		if err != nil {
			return nil, "", err
		}
		cfg, err := png.DecodeConfig(bytes.NewReader(b))
		if err != nil || abs(cfg.Width-want[i][0]) > 2 || abs(cfg.Height-want[i][1]) > 2 {
			return nil, fmt.Sprintf("page %d could not be rendered", i+1), nil
		}
		t := ""
		if i < len(texts) {
			t = texts[i]
		}
		if len(t) > o.TextBytes {
			t = t[:o.TextBytes]
		}
		pages = append(pages, Page{PNG: b, Text: t})
	}
	return pages, "", nil
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}

// pageSizes reads pdfinfo's "Page N size: W x H pts" and "Page N rot: R"
// lines and returns each page's size in pixels at dpi.
func pageSizes(info string, n, dpi int) [][2]int {
	out := make([][2]int, n)
	rot := make([]int, n)
	for _, l := range strings.Split(info, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[0] != "Page" {
			continue
		}
		i, err := strconv.Atoi(f[1])
		if err != nil || i < 1 || i > n {
			continue
		}
		switch {
		case f[2] == "size:" && len(f) >= 6 && f[4] == "x":
			w, err1 := strconv.ParseFloat(f[3], 64)
			h, err2 := strconv.ParseFloat(f[5], 64)
			if err1 == nil && err2 == nil && w > 0 && h > 0 && w < 1e6 && h < 1e6 {
				out[i-1] = [2]int{int(math.Ceil(w / 72 * float64(dpi))), int(math.Ceil(h / 72 * float64(dpi)))}
			}
		case f[2] == "rot:":
			rot[i-1], _ = strconv.Atoi(f[3])
		}
	}
	for i := range out {
		if rot[i]%180 != 0 {
			out[i][0], out[i][1] = out[i][1], out[i][0]
		}
	}
	return out
}

func encrypted(info []byte) string {
	if bytes.Contains(info, []byte("Incorrect password")) || bytes.Contains(info, []byte("Encrypted")) {
		return ": it is password-protected"
	}
	return ""
}

func pageNo(name string) int {
	base := strings.TrimSuffix(filepath.Base(name), ".png")
	n, _ := strconv.Atoi(base[strings.LastIndexByte(base, '-')+1:])
	return n
}

// run runs a tool under the limiter in dir with an empty environment and
// returns its standard output (at most 64 MB).
func run(ctx context.Context, o Options, dir, tool string, args ...string) ([]byte, error) {
	path, err := exec.LookPath(tool)
	if err != nil {
		return nil, fmt.Errorf("convert: %s: %w", tool, err)
	}
	argv := o.Limiter
	if len(argv) == 0 {
		self, err := os.Executable()
		if err != nil {
			return nil, err
		}
		argv = []string{self, LimitArg}
	}
	full := append(append(append([]string{}, argv...),
		"-as", strconv.FormatUint(o.MemoryBytes, 10), "-cpu", strconv.FormatUint(o.CPUSeconds, 10), "--", path), args...)
	cmd := exec.CommandContext(ctx, full[0], full[1:]...)
	cmd.Dir, cmd.Env = dir, []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir, "LANG=C.UTF-8"}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true, Pdeathsig: syscall.SIGKILL}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) } // the whole group
	cmd.WaitDelay = 5 * time.Second
	var out, errb limitedBuffer
	out.max, errb.max = 64<<20, 64<<10
	cmd.Stdout, cmd.Stderr = &out, &errb
	err = cmd.Run()
	if err != nil {
		return append(out.Bytes(), errb.Bytes()...), fmt.Errorf("%s: %w: %s", filepath.Base(tool), err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

type limitedBuffer struct {
	bytes.Buffer
	max int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > b.max {
		return 0, errors.New("output too large")
	}
	return b.Buffer.Write(p)
}

// LimitArg is the hidden mode in which this binary sets resource limits and
// then becomes the tool: argv is LimitArg -as BYTES -cpu SECONDS -- tool args.
const LimitArg = "__convert_limit"

// Limit is the hidden mode. It never returns on success.
func Limit(args []string) error {
	var as, cpu uint64
	for len(args) > 0 && args[0] != "--" {
		if len(args) < 2 {
			return errors.New("limit: missing value")
		}
		v, err := strconv.ParseUint(args[1], 10, 64)
		if err != nil {
			return err
		}
		switch args[0] {
		case "-as":
			as = v
		case "-cpu":
			cpu = v
		default:
			return fmt.Errorf("limit: unknown option %s", args[0])
		}
		args = args[2:]
	}
	if len(args) < 2 || as == 0 || cpu == 0 {
		return errors.New("limit: -as BYTES -cpu SECONDS -- tool args")
	}
	for _, l := range []struct {
		res int
		v   uint64
	}{
		{syscall.RLIMIT_AS, as},
		{syscall.RLIMIT_CPU, cpu},
		{syscall.RLIMIT_FSIZE, 256 << 20}, // no single output file over 256 MB
		{syscall.RLIMIT_NOFILE, 64},
		{syscall.RLIMIT_CORE, 0},
	} {
		if err := syscall.Setrlimit(l.res, &syscall.Rlimit{Cur: l.v, Max: l.v}); err != nil {
			return fmt.Errorf("limit: %w", err)
		}
	}
	return syscall.Exec(args[1], args[1:], os.Environ())
}
