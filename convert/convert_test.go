package convert

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	// The test binary stands in for cmd/convert's limit mode.
	if len(os.Args) > 1 && os.Args[1] == LimitArg {
		if err := Limit(os.Args[2:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
	}
	os.Exit(m.Run())
}

// tools skips unless Poppler is installed (CI installs it and sets
// PQR_REQUIRE_POPPLER=1, which turns the skip into a failure).
func tools(t *testing.T) {
	t.Helper()
	for _, n := range []string{"pdftoppm", "pdftotext", "pdfinfo"} {
		if _, err := exec.LookPath(n); err != nil {
			if os.Getenv("PQR_REQUIRE_POPPLER") != "" {
				t.Fatalf("%s not found and PQR_REQUIRE_POPPLER is set", n)
			}
			t.Skipf("%s not installed", n)
		}
	}
}

// makePDF writes a minimal PDF: one page per text, each width by height points.
func makePDF(width, height int, texts ...string) []byte {
	var b bytes.Buffer
	var offs []int
	obj := func(s string) {
		offs = append(offs, b.Len())
		fmt.Fprintf(&b, "%d 0 obj\n%s\nendobj\n", len(offs), s)
	}
	b.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	n := len(texts)
	kids := []string{}
	for i := range texts {
		kids = append(kids, fmt.Sprintf("%d 0 R", 4+2*i))
	}
	obj("<< /Type /Catalog /Pages 2 0 R >>")
	obj(fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), n))
	obj("<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	for i, t := range texts {
		obj(fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Resources << /Font << /F1 3 0 R >> >> /Contents %d 0 R >>", width, height, 5+2*i))
		s := fmt.Sprintf("BT /F1 18 Tf 40 %d Td (%s) Tj ET", height-60, t)
		obj(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(s), s))
	}
	x := b.Len()
	fmt.Fprintf(&b, "xref\n0 %d\n0000000000 65535 f \n", len(offs)+1)
	for _, o := range offs {
		fmt.Fprintf(&b, "%010d 00000 n \n", o)
	}
	fmt.Fprintf(&b, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offs)+1, x)
	return b.Bytes()
}

func TestPageSizes(t *testing.T) {
	info := "Pages:           3\nPage    1 size: 612 x 792 pts (letter)\nPage    1 rot:  0\n" +
		"Page    2 size: 595.276 x 841.89 pts (A4)\nPage    2 rot:  90\nPage    3 size: garbage\n"
	got := pageSizes(info, 3, 110)
	if got[0] != [2]int{935, 1210} || got[1] != [2]int{1287, 910} || got[2] != [2]int{0, 0} {
		t.Fatalf("%v", got)
	}
}

func TestIdentify(t *testing.T) {
	for _, c := range []struct {
		b    []byte
		want string
	}{
		{[]byte("%PDF-1.7\n"), PDF},
		{[]byte("\x89PNG\r\n\x1a\n...."), PNG},
		{[]byte{0xFF, 0xD8, 0xFF, 0xE0}, JPEG},
		{[]byte("GIF89a...."), GIF},
		{append([]byte("PK\x03\x04"), []byte("....[Content_Types].xml....word/document.xml")...), Office},
		{append([]byte("PK\x03\x04"), []byte("....some.zip")...), Other},
		{[]byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1, 0}, Office},
		{[]byte("MZ\x90\x00"), Other},
		{[]byte("<html>%PDF-1.7"), Text}, // a name or a late signature never counts: this is text
		{nil, Other},
		{[]byte("\xEF\xBB\xBF{\"bomFormat\": \"CycloneDX\"}\n"), JSON},
		{[]byte("  [1, 2]"), JSON},
		{[]byte("{\"truncated\": "), Text},
		{[]byte("ssl_ecdh_curve X25519MLKEM768:X25519;\r\n\tssl_prefer_server_ciphers on;\n"), Text},
		{[]byte("kexalgorithms \x1b[31m"), Other}, // a terminal escape
		{[]byte("caf\xe9"), Other},                // Latin-1, not UTF-8
		{[]byte("a\u0085b"), Other},               // a C1 control
	} {
		if got := Identify(c.b); got != c.want {
			t.Errorf("Identify(%q) = %s, want %s", c.b, got, c.want)
		}
	}
}

func TestPDF(t *testing.T) {
	tools(t)
	r, err := Convert(context.Background(), makePDF(612, 792, "First page PQR-ONE", "Second page PQR-TWO"), Options{})
	if err != nil {
		t.Fatal(err)
	}
	if r.State != Converted || len(r.Pages) != 2 || r.Type != PDF || len(r.SHA256) != 64 {
		t.Fatalf("%+v", r.State)
	}
	for i, want := range []string{"PQR-ONE", "PQR-TWO"} {
		p := r.Pages[i]
		cfg, err := png.DecodeConfig(bytes.NewReader(p.PNG))
		if err != nil || cfg.Width != 935 || cfg.Height != 1210 { // 8.5 by 11 inches at 110 DPI
			t.Errorf("page %d: %v %dx%d", i+1, err, cfg.Width, cfg.Height)
		}
		if !strings.Contains(p.Text, want) {
			t.Errorf("page %d text %q lacks %s", i+1, p.Text, want)
		}
	}
}

func TestPDFLimits(t *testing.T) {
	tools(t)
	ctx := context.Background()
	check := func(name string, data []byte, o Options, state, msg string) {
		t.Helper()
		start := time.Now()
		r, err := Convert(ctx, data, o)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.State != state || !strings.Contains(r.Error, msg) {
			t.Errorf("%s: %s %q, want %s %q", name, r.State, r.Error, state, msg)
		}
		t.Logf("%s: %s %q in %v", name, r.State, r.Error, time.Since(start).Round(time.Millisecond))
	}
	check("too many pages", makePDF(612, 792, "a", "b", "c"), Options{MaxPages: 2}, Rejected, "has 3 pages")
	// A page 200 inches square is 484 million pixels at 110 DPI: refused
	// before rendering.
	check("huge page", makePDF(14400, 14400, "x"), Options{}, Rejected, "page 1 is too large to show")
	// Allowed to render, it exhausts the memory limit; Poppler then writes a
	// 1-by-1 image and exits 0, which the size check catches.
	check("out of memory", makePDF(14400, 14400, "x"), Options{MaxPixels: 1 << 30, MemoryBytes: 256 << 20}, Rejected, "page 1 could not be rendered")
	check("truncated", makePDF(612, 792, "a")[:200], Options{}, Rejected, "could not be read")
	check("time limit", makePDF(612, 792, "a"), Options{Timeout: time.Millisecond}, Rejected, "too long")
	check("too big a file", append(makePDF(612, 792, "a"), make([]byte, 2<<20)...), Options{MaxBytes: 1 << 20}, Rejected, "larger than 1 MB")
}

// pngHeader writes a PNG whose header claims a size its data does not have.
func pngHeader(w, h uint32) []byte {
	var b bytes.Buffer
	b.WriteString("\x89PNG\r\n\x1a\n")
	ihdr := make([]byte, 13)
	binary.BigEndian.PutUint32(ihdr[0:], w)
	binary.BigEndian.PutUint32(ihdr[4:], h)
	ihdr[8], ihdr[9] = 8, 2
	chunk := append([]byte("IHDR"), ihdr...)
	binary.Write(&b, binary.BigEndian, uint32(13)) //nolint:errcheck
	b.Write(chunk)
	binary.Write(&b, binary.BigEndian, crc32.ChecksumIEEE(chunk)) //nolint:errcheck
	return b.Bytes()
}

func TestImages(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 40, 30))
	for x := 0; x < 40; x++ {
		img.Set(x, x%30, color.RGBA{200, 10, 10, 255})
	}
	var j bytes.Buffer
	_ = jpeg.Encode(&j, img, nil)
	// A polyglot: a JPEG with a ZIP appended. The re-encoded page carries none of it.
	poly := append(j.Bytes(), []byte("PK\x03\x04SECRET-PAYLOAD")...)
	r, err := Convert(context.Background(), poly, Options{})
	if err != nil || r.State != Converted || r.Type != JPEG || len(r.Pages) != 1 {
		t.Fatalf("%v %+v", err, r)
	}
	if bytes.Contains(r.Pages[0].PNG, []byte("SECRET-PAYLOAD")) || Identify(r.Pages[0].PNG) != PNG {
		t.Fatal("the appended payload survived re-encoding")
	}
	// A decompression bomb is refused from its header alone.
	r, _ = Convert(context.Background(), pngHeader(100000, 100000), Options{})
	if r.State != Rejected || !strings.Contains(r.Error, "100000 by 100000") {
		t.Fatalf("bomb: %+v", r)
	}
	r, _ = Convert(context.Background(), pngHeader(10, 10), Options{})
	if r.State != Rejected || !strings.Contains(r.Error, "could not be read") {
		t.Fatalf("truncated: %+v", r)
	}
}

func TestOtherFiles(t *testing.T) {
	r, _ := Convert(context.Background(), append([]byte("PK\x03\x04"), []byte("[Content_Types].xml xl/workbook.xml")...), Options{})
	if r.State != NeedsPDF {
		t.Fatalf("xlsx: %+v", r)
	}
	// A script is text: passed on unchanged for a verifier to read as an
	// export (it finds no setting), never run. A binary is refused.
	r, _ = Convert(context.Background(), []byte("#!/bin/sh\nrm -rf /\n"), Options{})
	if r.State != Converted || r.Type != Text || len(r.Pages) != 0 {
		t.Fatalf("script: %+v", r)
	}
	r, _ = Convert(context.Background(), []byte("\x7fELF\x02\x01\x01\x00"), Options{})
	if r.State != Rejected {
		t.Fatalf("binary: %+v", r)
	}
}

func TestLimitMode(t *testing.T) {
	if err := Limit([]string{"-as", "x"}); err == nil {
		t.Fatal("bad arguments accepted")
	}
	// The child really runs under the limits: ulimit reports them. Not under
	// the race detector, whose runtime reserves more address space than the
	// limit allows before the exec (the converter is never built with it).
	if raceEnabled {
		t.Skip("the race detector's runtime cannot start under a 1 GB address-space limit")
	}
	self, _ := os.Executable()
	out, err := exec.Command(self, LimitArg, "-as", "1073741824", "-cpu", "7", "--", "/bin/sh", "-c", "ulimit -v; ulimit -t; ulimit -n").CombinedOutput()
	if err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	var got []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" && strings.Trim(l, "0123456789") == "" {
			got = append(got, l)
		}
	}
	if len(got) != 3 || got[0] != "1048576" || got[1] != "7" || got[2] != "64" {
		t.Fatalf("limits in the child: %q", out)
	}
}
