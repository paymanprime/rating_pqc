// Package ccadb loads CCADB's certificate reports and builds the P-256 CA
// index: every public CA certificate that can reach a Chrome trust anchor, with
// its key type, owner and validity. Stage 1 uses it to name CA owners in
// reports, to check the classifier, and as an offline test oracle.
package ccadb

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/pki/keyclass"
)

// Report URLs (https://www.ccadb.org/resources).
const (
	AllCertsV5URL = "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatV5"
	AllCertsV4URL = "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificateRecordsCSVFormatv4"
	PEMDecadeURL  = "https://ccadb.my.salesforce-sites.com/ccadb/AllCertificatePEMsCSVFormat?NotBeforeDecade=%d"
	ChromeTLSURL  = "https://ccadb.my.salesforce-sites.com/ccadb/Report?Name=ChromeTLSServerAuthenticationCSV"
)

// PEMDecades are the decades whose PEM reports are fetched.
var PEMDecades = []int{2000, 2010, 2020}

// Record is one row of the all-certificate report.
type Record struct {
	Owner, Name, SHA256, ParentSHA256 string
	RecordType                        string // "root" or "intermediate"
	Revoked                           bool
	ValidTo                           time.Time
}

// Logical columns and the header names CCADB has used for them. Matching is on
// the lower-cased, trimmed header.
var columns = map[string][]string{
	"owner":   {"ca owner"},
	"name":    {"certificate name"},
	"sha256":  {"sha-256 fingerprint"},
	"parent":  {"parent sha-256 fingerprint"},
	"type":    {"certificate record type"},
	"revoked": {"revocation status", "revoked status"},
	"validto": {"valid to (gmt)", "valid to"},
}

func headerIndex(h []string, required ...string) (map[string]int, error) {
	idx := map[string]int{}
	for i, name := range h {
		n := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "\ufeff")))
		for logical, aliases := range columns {
			for _, a := range aliases {
				if n == a {
					idx[logical] = i
				}
			}
		}
	}
	var missing []string
	for _, r := range required {
		if _, ok := idx[r]; !ok {
			missing = append(missing, r)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("ccadb: required columns missing: %v", missing)
	}
	return idx, nil
}

func normFP(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(s)))
}

func reader(b []byte) *csv.Reader {
	r := csv.NewReader(bytes.NewReader(b))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	return r
}

var dateFormats = []string{"2006.01.02", "2006-01-02", "2006-01-02T15:04:05Z", "1/2/2006", "2006.01.02 15:04:05"}

func parseDate(s string) (time.Time, error) {
	s = strings.TrimSpace(s)
	for _, f := range dateFormats {
		if t, err := time.Parse(f, s); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("ccadb: unparsed date %q", s)
}

// ParseAllCerts reads the all-certificate CSV (V5 or V4) and checks that the
// required columns are present and fingerprints are unique.
func ParseAllCerts(b []byte) ([]Record, error) {
	r := reader(b)
	h, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("ccadb: header: %w", err)
	}
	idx, err := headerIndex(h, "owner", "name", "sha256", "parent", "type", "revoked", "validto")
	if err != nil {
		return nil, err
	}
	var out []Record
	seen := map[string]bool{}
	for line := 2; ; line++ {
		row, err := r.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("ccadb: line %d: %w", line, err)
		}
		get := func(k string) string {
			if i := idx[k]; i < len(row) {
				return strings.TrimSpace(row[i])
			}
			return ""
		}
		rec := Record{Owner: get("owner"), Name: get("name"), SHA256: normFP(get("sha256")), ParentSHA256: normFP(get("parent"))}
		if len(rec.SHA256) != 64 {
			return nil, fmt.Errorf("ccadb: line %d: bad fingerprint %q", line, get("sha256"))
		}
		if seen[rec.SHA256] {
			return nil, fmt.Errorf("ccadb: line %d: duplicate fingerprint %s", line, rec.SHA256)
		}
		seen[rec.SHA256] = true
		switch t := strings.ToLower(get("type")); {
		case strings.HasPrefix(t, "root"):
			rec.RecordType = "root"
		case strings.HasPrefix(t, "intermediate"):
			rec.RecordType = "intermediate"
		default:
			return nil, fmt.Errorf("ccadb: line %d: record type %q", line, get("type"))
		}
		rv := strings.ToLower(get("revoked"))
		rec.Revoked = rv != "" && rv != "not revoked"
		if v := get("validto"); v != "" {
			if rec.ValidTo, err = parseDate(v); err != nil {
				return nil, fmt.Errorf("line %d: %w", line, err)
			}
		}
		out = append(out, rec)
	}
	return out, nil
}

// ParentResolution is the share of intermediates whose parent fingerprint is a
// row of the same report. The plan requires at least 99.9%.
func ParentResolution(recs []Record) float64 {
	have := map[string]bool{}
	for _, r := range recs {
		have[r.SHA256] = true
	}
	n, ok := 0, 0
	for _, r := range recs {
		if r.RecordType != "intermediate" {
			continue
		}
		n++
		if have[r.ParentSHA256] {
			ok++
		}
	}
	if n == 0 {
		return 1
	}
	return float64(ok) / float64(n)
}

// ParsePEMReport reads a PEM report and returns certificates by fingerprint.
// The SHA-256 of each DER must equal its fingerprint column.
func ParsePEMReport(b []byte) (map[string]*x509.Certificate, error) {
	r := reader(b)
	h, err := r.Read()
	if err != nil {
		return nil, fmt.Errorf("ccadb pem: header: %w", err)
	}
	fpCol, pemCol := -1, -1
	for i, name := range h {
		n := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "\ufeff")))
		if n == "sha-256 fingerprint" {
			fpCol = i
		}
		if strings.Contains(n, "pem") {
			pemCol = i
		}
	}
	if fpCol < 0 || pemCol < 0 {
		return nil, errors.New("ccadb pem: fingerprint or PEM column missing")
	}
	out := map[string]*x509.Certificate{}
	for line := 2; ; line++ {
		row, err := r.Read()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, fmt.Errorf("ccadb pem: line %d: %w", line, err)
		}
		if fpCol >= len(row) || pemCol >= len(row) {
			continue
		}
		blk, _ := pem.Decode([]byte(strings.TrimSpace(strings.Trim(row[pemCol], "'"))))
		if blk == nil {
			return nil, fmt.Errorf("ccadb pem: line %d: no PEM block", line)
		}
		sum := sha256.Sum256(blk.Bytes)
		fp := normFP(row[fpCol])
		if hex.EncodeToString(sum[:]) != fp {
			return nil, fmt.Errorf("ccadb pem: line %d: SHA-256 of the DER does not equal fingerprint %s", line, fp)
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, fmt.Errorf("ccadb pem: line %d: %w", line, err)
		}
		out[fp] = c
	}
}

// ParseFingerprintReport reads any CCADB CSV with a SHA-256 fingerprint column,
// such as the Chrome TLS server-authentication report.
func ParseFingerprintReport(b []byte) (map[string]bool, error) {
	r := reader(b)
	h, err := r.Read()
	if err != nil {
		return nil, err
	}
	idx, err := headerIndex(h, "sha256")
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for {
		row, err := r.Read()
		if err == io.EOF {
			return out, nil
		}
		if err != nil {
			return nil, err
		}
		if idx["sha256"] < len(row) {
			if fp := normFP(row[idx["sha256"]]); len(fp) == 64 {
				out[fp] = true
			}
		}
	}
}

// Entry is one row of the P-256 CA index (table ca_cert).
type Entry struct {
	CertSHA256      string    `json:"cert_sha256"`
	SPKISHA256      string    `json:"spki_sha256"`
	Subject         string    `json:"subject"`
	Name            string    `json:"name"`
	Owner           string    `json:"ca_owner"`
	RecordType      string    `json:"record_type"`
	KeyClass        string    `json:"key_class"`
	NotAfter        time.Time `json:"not_after"`
	ParentSHA256    string    `json:"parent_sha256,omitempty"`
	ChromeAnchor    bool      `json:"chrome_anchor"`
	ChromeReachable bool      `json:"chrome_reachable"`
}

// Build joins the records to their certificates and marks Chrome
// reachability, keeping unexpired, unrevoked certificates. anchors is the set
// of Chrome TLS anchor fingerprints from the Chrome Root Store snapshot.
func Build(recs []Record, certs map[string]*x509.Certificate, anchors map[string]bool, now time.Time) ([]Entry, []string) {
	byFP := map[string]Record{}
	for _, r := range recs {
		byFP[r.SHA256] = r
	}
	reach := map[string]bool{}
	var reachable func(fp string, depth int, seen map[string]bool) bool
	reachable = func(fp string, depth int, seen map[string]bool) bool {
		if v, ok := reach[fp]; ok {
			return v
		}
		if anchors[fp] {
			return true
		}
		r, ok := byFP[fp]
		if !ok || seen[fp] || depth > 16 || r.ParentSHA256 == "" || r.ParentSHA256 == fp {
			return false // unknown parent, a cycle (guarded), or a root that is not a Chrome anchor
		}
		seen[fp] = true
		v := reachable(r.ParentSHA256, depth+1, seen)
		reach[fp] = v
		return v
	}
	var out []Entry
	var noPEM []string
	for _, r := range recs {
		c, ok := certs[r.SHA256]
		if !ok {
			noPEM = append(noPEM, r.SHA256)
			continue
		}
		if r.Revoked || now.After(c.NotAfter) {
			continue
		}
		spki := keyclass.SPKISHA256(c)
		out = append(out, Entry{
			CertSHA256: r.SHA256, SPKISHA256: hex.EncodeToString(spki[:]), Subject: c.Subject.String(), Name: r.Name,
			Owner: r.Owner, RecordType: r.RecordType, KeyClass: keyclass.OfCert(c), NotAfter: c.NotAfter,
			ParentSHA256: r.ParentSHA256, ChromeAnchor: anchors[r.SHA256], ChromeReachable: reachable(r.SHA256, 0, map[string]bool{}),
		})
	}
	return out, noPEM
}

// Golden is one named example the index must classify as expected.
type Golden struct {
	Name     string `json:"name"`
	KeyClass string `json:"key_class"`
	Source   string `json:"source"`
}

// Check is the result of one cross-check.
type Check struct {
	Name   string `json:"name"`
	Pass   bool   `json:"pass"`
	Detail string `json:"detail"`
}

// Expected values from published counts in the week of 2 December 2026.
const (
	ExpectedP256Roots        = 3
	ExpectedP256Subordinates = 330
	SubordinateTolerance     = 0.10
	MinParentResolution      = 0.999
)

// CrossCheck compares the index with independently published facts. A failed
// check does not stop the job; the classifier cannot be signed off until someone
// has explained the difference in writing.
func CrossCheck(idx []Entry, storeRoots, storeAnchors, chromeReport map[string]bool, p256Roots int, golden []Golden) []Check {
	var out []Check
	// 1. The textproto's root anchors and CCADB's Chrome TLS report are two
	// publications of the same fact.
	missing, extra := diff(storeRoots, chromeReport)
	out = append(out, Check{"chrome anchors equal CCADB Chrome TLS report", len(missing) == 0 && len(extra) == 0,
		fmt.Sprintf("store roots %d, report %d; only in store %v; only in report %v", len(storeRoots), len(chromeReport), missing, extra)})
	// 2. Three P-256 roots.
	out = append(out, Check{"P-256 Chrome roots", p256Roots == ExpectedP256Roots, fmt.Sprintf("%d, expected %d", p256Roots, ExpectedP256Roots)})
	// 3. P-256 subordinates within 10% of Chrome's count of about 330.
	n, keys := 0, map[string]bool{}
	for _, e := range idx {
		if e.RecordType == "intermediate" && e.ChromeReachable && keyclass.IsP256(e.KeyClass) {
			n++
			keys[e.SPKISHA256] = true
		}
	}
	dev := math.Abs(float64(n)-ExpectedP256Subordinates) / ExpectedP256Subordinates
	out = append(out, Check{"P-256 subordinate CAs within 10% of 330", dev <= SubordinateTolerance,
		fmt.Sprintf("%d certificates (%d distinct keys); deviation %.1f%%", n, len(keys), 100*dev)})
	// 4. Named golden examples.
	byName := map[string][]Entry{}
	for _, e := range idx {
		byName[strings.ToLower(e.Name)] = append(byName[strings.ToLower(e.Name)], e)
		if cn := cnOf(e.Subject); cn != "" && !strings.EqualFold(cn, e.Name) {
			byName[strings.ToLower(cn)] = append(byName[strings.ToLower(cn)], e)
		}
	}
	for _, g := range golden {
		es := byName[strings.ToLower(g.Name)]
		pass, detail := len(es) > 0, ""
		for _, e := range es {
			if e.KeyClass != g.KeyClass {
				pass = false
			}
			detail += fmt.Sprintf("%s:%s ", e.CertSHA256[:12], e.KeyClass)
		}
		if len(es) == 0 {
			detail = "not found among unexpired, unrevoked certificates"
		}
		out = append(out, Check{"golden: " + g.Name + " is " + g.KeyClass, pass, strings.TrimSpace(detail)})
	}
	return out
}

func cnOf(subject string) string {
	for _, part := range strings.Split(subject, ",") {
		if strings.HasPrefix(part, "CN=") {
			return strings.TrimPrefix(part, "CN=")
		}
	}
	return ""
}

func diff(a, b map[string]bool) (onlyA, onlyB []string) {
	for k := range a {
		if !b[k] {
			onlyA = append(onlyA, k[:12])
		}
	}
	for k := range b {
		if !a[k] {
			onlyB = append(onlyB, k[:12])
		}
	}
	return
}
