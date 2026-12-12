package convert

import (
	"archive/zip"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func soffice(t *testing.T) string {
	t.Helper()
	tools(t)
	p, err := exec.LookPath("soffice")
	if err != nil {
		if os.Getenv("PQR_REQUIRE_SOFFICE") != "" {
			t.Fatal("soffice not found and PQR_REQUIRE_SOFFICE is set")
		}
		t.Skip("LibreOffice not installed")
	}
	return p
}

func ooxml(t *testing.T, files map[string]string) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, name := range []string{"[Content_Types].xml", "_rels/.rels"} {
		w, _ := z.Create(name)
		w.Write([]byte(files[name])) //nolint:errcheck
	}
	for name, body := range files {
		if name == "[Content_Types].xml" || name == "_rels/.rels" {
			continue
		}
		w, _ := z.Create(name)
		w.Write([]byte(body)) //nolint:errcheck
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func docx(t *testing.T, text string) []byte {
	return ooxml(t, map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>`,
		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>`,
		"word/document.xml": `<?xml version="1.0" encoding="UTF-8"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">` +
			`<w:body><w:p><w:r><w:t>` + text + `</w:t></w:r></w:p></w:body></w:document>`,
	})
}

func xlsx(t *testing.T, text string) []byte {
	return ooxml(t, map[string]string{
		"[Content_Types].xml": `<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">` +
			`<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>` +
			`<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>` +
			`<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>`,
		"_rels/.rels": `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>`,
		"xl/workbook.xml": `<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" ` +
			`xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets><sheet name="Inventory" sheetId="1" r:id="rId1"/></sheets></workbook>`,
		"xl/_rels/workbook.xml.rels": `<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` +
			`<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>`,
		"xl/worksheets/sheet1.xml": `<?xml version="1.0" encoding="UTF-8"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">` +
			`<sheetData><row r="1"><c r="A1" t="inlineStr"><is><t>` + text + `</t></is></c></row></sheetData></worksheet>`,
	})
}

// Word and Excel files become page images and text; a file that only looks
// like Office is refused; without LibreOffice they wait for a PDF.
func TestOffice(t *testing.T) {
	so := soffice(t)
	o := Options{Soffice: so, Timeout: 2 * time.Minute, TempDir: t.TempDir()}
	for name, b := range map[string][]byte{"docx": docx(t, "PQR OFFICE MARKER inventory"), "xlsx": xlsx(t, "PQR OFFICE MARKER inventory")} {
		if officeExt(b) != name {
			t.Errorf("%s identified as %q", name, officeExt(b))
		}
		r, err := Convert(context.Background(), b, o)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if r.State != Converted || r.Type != Office || len(r.Pages) == 0 || !bytes.HasPrefix(r.Pages[0].PNG, []byte("\x89PNG")) ||
			!strings.Contains(r.Pages[0].Text, "PQR OFFICE MARKER") {
			t.Errorf("%s: %s %q %d pages", name, r.State, r.Error, len(r.Pages))
		}
	}
	junk := append([]byte("PK\x03\x04"), []byte("....[Content_Types].xml....word/document.xml not really a zip")...)
	if r, err := Convert(context.Background(), junk, o); err != nil || r.State != Rejected {
		t.Errorf("junk: %s %v", r.State, err)
	}
	if r, _ := Convert(context.Background(), docx(t, "x"), Options{}); r.State != NeedsPDF {
		t.Errorf("without LibreOffice: %s", r.State)
	}
	// Nothing is left behind in the temporary directory.
	left, _ := filepath.Glob(filepath.Join(o.TempDir, "*"))
	if len(left) != 0 {
		t.Errorf("left behind: %v", left)
	}
}

// The profile refuses macros and link updates.
func TestOfficeProfile(t *testing.T) {
	for _, want := range []string{`"MacroSecurityLevel" oor:op="fuse"><value>3<`, `"DisableMacrosExecution" oor:op="fuse"><value>true<`,
		`Office.Writer/Content/Update"><prop oor:name="Link" oor:op="fuse"><value>2<`, `Office.Calc/Content/Update"><prop oor:name="Link" oor:op="fuse"><value>2<`} {
		if !strings.Contains(officeProfile, want) {
			t.Errorf("profile lacks %s", want)
		}
	}
}
