package cmvp

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func page(t *testing.T, name string, n int) *Cert {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name + ".html")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(n, b)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestParse(t *testing.T) {
	c := page(t, "active", 5301)
	if c.Module != "Example Crypto Provider based on the OpenSSL FIPS Provider" || c.Vendor != "Example Software, Inc." ||
		c.Status != "Active" || c.Standard != "FIPS 140-3" || c.Sunset == nil || c.Sunset.Year() != 2031 || !c.Active() {
		t.Errorf("%+v", c)
	}
	if len(c.Algorithms) != 16 || !strings.Contains(strings.Join(c.Algorithms, "|"), "ML-KEM KeyGen (FIPS203)") {
		t.Errorf("algorithms: %q", c.Algorithms)
	}
	b, _ := os.ReadFile("testdata/active.html")
	if _, err := Parse(5302, b); err == nil {
		t.Error("a page for another certificate was accepted")
	}
	if _, err := Parse(5301, []byte("<html><h3>Certificate #5301</h3></html>")); err == nil {
		t.Error("a page without a Details panel was accepted")
	}
}

func TestParseClaim(t *testing.T) {
	c, err := ParseClaim("We use the module in CMVP certificate #5301.\nVendor: Example Software Inc\nModule: Example Crypto Provider based on the OpenSSL FIPS Provider\nAlgorithms: ML-KEM-768, ML-DSA-65; AES-GCM\n")
	if err != nil || c.Number != 5301 || c.Vendor != "Example Software Inc" || len(c.Algorithms) != 3 || c.Algorithms[2] != "AES-GCM" {
		t.Errorf("%+v %v", c, err)
	}
	if _, err := ParseClaim("Certificate: 5301"); err == nil || !strings.Contains(err.Error(), "vendor") {
		t.Errorf("no vendor: %v", err)
	}
	if _, err := ParseClaim("We use validated modules."); err == nil {
		t.Error("no number accepted")
	}
}

// TestW06: an active certificate earns E3; a historical one, a vendor
// mismatch and an algorithm not listed do not.
func TestW06(t *testing.T) {
	claim := Claim{Number: 5301, Vendor: "example software inc", Module: "Example Crypto Provider based on the OpenSSL FIPS Provider",
		Algorithms: []string{"ML-KEM-768", "ML-DSA-65", "AES-GCM"}}
	for _, c := range []struct {
		name  string
		cert  *Cert
		claim func(Claim) Claim
		e3    bool
		want  string
	}{
		{"active", page(t, "active", 5301), func(c Claim) Claim { return c }, true, "does not name the parameter set"},
		{"historical", page(t, "historical", 4100), func(c Claim) Claim { c.Number = 4100; return c }, false, "Historical, not active"},
		{"vendor mismatch", page(t, "active", 5301), func(c Claim) Claim { c.Vendor = "Other Vendor Ltd"; return c }, false, "names vendor"},
		{"algorithm not listed", page(t, "active", 5301), func(c Claim) Claim { c.Algorithms = append(c.Algorithms, "SLH-DSA-SHA2-128s"); return c }, false, "does not list SLH-DSA"},
	} {
		r := Check(c.claim(claim), c.cert)
		var all []string
		for _, f := range r.Findings {
			all = append(all, f.Kind+": "+f.Detail)
		}
		if r.E3 != c.e3 || !strings.Contains(strings.Join(all, "\n"), c.want) {
			t.Errorf("%s: E3=%v %q", c.name, r.E3, all)
		}
		t.Logf("%-22s E3=%-5v %s", c.name, r.E3, strings.Join(all, "; "))
	}
}

func TestClient(t *testing.T) {
	b, _ := os.ReadFile("testdata/active.html")
	mux := http.NewServeMux()
	mux.HandleFunc("/certificate/5301", func(w http.ResponseWriter, r *http.Request) { w.Write(b) })
	mux.HandleFunc("/mirror/5301.json", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"metadata":{},"certificate":{"status":"Historical","vendor_name":"Example Software, Inc.","module_name":"Example Crypto Provider based on the OpenSSL FIPS Provider"}}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	cl := &Client{HTTP: srv.Client(), PageBase: srv.URL + "/certificate/", Mirror: srv.URL + "/mirror/"}
	c, err := cl.Fetch(context.Background(), 5301)
	if err != nil || !c.Active() {
		t.Fatalf("%+v %v", c, err)
	}
	if d := cl.CrossCheck(context.Background(), c); len(d) != 1 || !strings.Contains(d[0], "status") {
		t.Errorf("cross-check: %q", d)
	}
	if _, err := cl.Fetch(context.Background(), 404); err == nil {
		t.Error("a missing page was accepted")
	}
	if _, err := cl.Fetch(context.Background(), -1); err == nil {
		t.Error("a negative number was fetched")
	}
	cl.Mirror = srv.URL + "/nothing/"
	if d := cl.CrossCheck(context.Background(), c); d != nil {
		t.Errorf("an unreachable mirror is a disagreement: %q", d)
	}
}

func FuzzParse(f *testing.F) {
	b, _ := os.ReadFile("testdata/active.html")
	f.Add(b)
	f.Fuzz(func(t *testing.T, page []byte) { Parse(5301, page) })
}
