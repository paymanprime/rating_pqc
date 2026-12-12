package convert

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strconv"
)

// Word, Excel and PowerPoint files (Stage 4 plan, "Supplier file and
// uploads") are converted to PDF by LibreOffice in the sandbox, under the
// same limits as Poppler, with a fresh profile per file whose settings
// refuse to run macros and never update links; the sandbox has no network.
// The PDF then goes through the PDF path, so a supplier's document becomes
// page images and text like any other.

// officeProfile is the LibreOffice user profile's settings.
const officeProfile = `<?xml version="1.0" encoding="UTF-8"?>
<oor:items xmlns:oor="http://openoffice.org/2001/registry" xmlns:xs="http://www.w3.org/2001/XMLSchema" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="MacroSecurityLevel" oor:op="fuse"><value>3</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="DisableMacrosExecution" oor:op="fuse"><value>true</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="BlockUntrustedRefererLinks" oor:op="fuse"><value>true</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Security/Scripting"><prop oor:name="WarnSaveOrSendDoc" oor:op="fuse"><value>false</value></prop></item>
<item oor:path="/org.openoffice.Office.Writer/Content/Update"><prop oor:name="Link" oor:op="fuse"><value>2</value></prop></item>
<item oor:path="/org.openoffice.Office.Calc/Content/Update"><prop oor:name="Link" oor:op="fuse"><value>2</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="UseOpenCL" oor:op="fuse"><value>false</value></prop></item>
<item oor:path="/org.openoffice.Office.Common/Misc"><prop oor:name="FirstRun" oor:op="fuse"><value>false</value></prop></item>
</oor:items>
`

// officeExt names an Office file's format from its content, for
// LibreOffice's filters. An unknown kind is refused.
func officeExt(b []byte) string {
	if bytes.HasPrefix(b, []byte("PK\x03\x04")) {
		switch {
		case bytes.Contains(b, []byte("word/")):
			return "docx"
		case bytes.Contains(b, []byte("xl/")):
			return "xlsx"
		case bytes.Contains(b, []byte("ppt/")):
			return "pptx"
		}
		return ""
	}
	utf16 := func(s string) []byte {
		var o []byte
		for _, c := range s {
			o = append(o, byte(c), 0)
		}
		return o
	}
	switch {
	case bytes.Contains(b, utf16("WordDocument")):
		return "doc"
	case bytes.Contains(b, utf16("Workbook")), bytes.Contains(b, utf16("Book")):
		return "xls"
	case bytes.Contains(b, utf16("PowerPoint Document")):
		return "ppt"
	}
	return ""
}

// office converts an Office file to PDF. A message is for the supplier.
func office(ctx context.Context, data []byte, o Options) ([]byte, string, error) {
	ext := officeExt(data)
	if ext == "" {
		return nil, "not a Word, Excel or PowerPoint file we can read", nil
	}
	dir, err := os.MkdirTemp(o.TempDir, "office-")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(dir)
	user := filepath.Join(dir, "profile", "user")
	if err := os.MkdirAll(user, 0o700); err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(filepath.Join(user, "registrymodifications.xcu"), []byte(officeProfile), 0o600); err != nil {
		return nil, "", err
	}
	in := filepath.Join(dir, "upload."+ext)
	if err := os.WriteFile(in, data, 0o400); err != nil {
		return nil, "", err
	}
	out := filepath.Join(dir, "out")
	if err := os.Mkdir(out, 0o700); err != nil {
		return nil, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	oo := o
	oo.MemoryBytes = o.OfficeMemoryBytes
	_, err = run(ctx, oo, dir, o.Soffice, "--headless", "--invisible", "--norestore", "--nolockcheck", "--nodefault", "--nologo",
		"-env:UserInstallation=file://"+filepath.Join(dir, "profile"), "--convert-to", "pdf", "--outdir", out, in)
	if ctx.Err() != nil {
		return nil, "the document took too long to convert", nil
	}
	b, rerr := os.ReadFile(filepath.Join(out, "upload.pdf"))
	if err != nil || rerr != nil || !bytes.HasPrefix(b, []byte("%PDF-")) {
		return nil, "the document could not be converted; save it as PDF and upload that", nil
	}
	if int64(len(b)) > 4*o.MaxBytes {
		return nil, "the converted document is too large (" + strconv.Itoa(len(b)>>20) + " MB)", nil
	}
	return b, "", nil
}
