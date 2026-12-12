package api

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/web/api/apiauth"
)

// X-08, the API: a key this stack does not hold whose identifier names the
// other region, and a key it holds for a tenant that has moved, are both
// answered 421 with the right base URL; neither is served.
func TestRegionRouting(t *testing.T) {
	w := newWorld(t)
	misdirected := func(r resp, base string) {
		t.Helper()
		var e struct {
			Error Error `json:"error"`
		}
		if r.code != http.StatusMisdirectedRequest || json.Unmarshal([]byte(r.body), &e) != nil || e.Error.Code != "misdirected" ||
			e.Error.BaseURL != base+"/api/v1" {
			t.Fatalf("want 421 to %s, got %d %s", base, r.code, r.body)
		}
		if strings.Contains(r.body, "ALPHA") || strings.Contains(r.body, "Payroll") {
			t.Errorf("a misdirected answer carries data: %s", r.body)
		}
	}
	if r := w.do(w.keys["aRead"], "GET", "/api/v1/suppliers", "", ""); r.code != http.StatusOK {
		t.Fatalf("local key: %d %s", r.code, r.body)
	}
	// An EU key sent to the US stack.
	tok, _, _ := apiauth.NewKey("eu", tA, []string{"read"}, 3600e9, w.cfg.now())
	misdirected(w.do(tok, "GET", "/api/v1/suppliers", "", ""), "https://eu.app.pqr.test")
	// Alpha moves to the EU: its US key, still held here for seven days, is not served.
	if _, err := w.su.Exec(`UPDATE directory.tenant_region SET region = 'eu' WHERE tenant_id = $1`, tA); err != nil {
		t.Fatal(err)
	}
	misdirected(w.do(w.keys["aRead"], "GET", "/api/v1/suppliers", "", ""), "https://eu.app.pqr.test")
	misdirected(w.do(w.keys["aWrite"], "POST", "/api/v1/campaigns", "application/json", `{}`), "https://eu.app.pqr.test")
	if r := w.do(w.keys["bWrite"], "GET", "/api/v1/suppliers", "", ""); r.code != http.StatusOK {
		t.Errorf("Beta, still in the US: %d", r.code)
	}
	// The reverse: the EU stack, holding Alpha's copied keys, serves them;
	// a US key it does not hold goes back to the US.
	w.cfg.Region.Local = "eu"
	if r := w.do(w.keys["aRead"], "GET", "/api/v1/suppliers", "", ""); r.code != http.StatusOK {
		t.Errorf("EU stack, Alpha's key: %d %s", r.code, r.body)
	}
	misdirected(w.do(w.keys["bWrite"], "GET", "/api/v1/suppliers", "", ""), "https://app.pqr.test")
	us, _, _ := apiauth.NewKey("us", tB, []string{"read"}, 3600e9, w.cfg.now())
	misdirected(w.do(us, "GET", "/api/v1/suppliers", "", ""), "https://app.pqr.test")
}
