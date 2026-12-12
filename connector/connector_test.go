package connector

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestMappingValidate(t *testing.T) {
	m := DefaultMapping()
	if err := m.Validate(); err != nil {
		t.Fatal(err)
	}
	partial := Mapping{ScoreTable: "u_pqr_score", ScoreFields: map[string]string{"band": "u_grade"}}.Merge()
	if partial.ScoreTable != "u_pqr_score" || partial.VendorTable != "core_company" || partial.ScoreFields["band"] != "u_grade" ||
		partial.ScoreFields["score"] != "score" || partial.Validate() != nil {
		t.Errorf("merged %+v", partial)
	}
	for _, bad := range []func(*Mapping){
		func(m *Mapping) { m.VendorTable = "core_company^ORDERBYname" },
		func(m *Mapping) { m.VendorRef = "vendor=1^source" },
		func(m *Mapping) { m.ScoreFields["score"] = "Score" },
		func(m *Mapping) { m.VendorQuery = "vendor=true^NQactive=false" },
		func(m *Mapping) { m.VendorQuery = "vendor=true^ORDERBYDESCname" },
		func(m *Mapping) { m.VendorQuery = "vendor=true\n" },
		func(m *Mapping) { m.IssueOpenValue = "1^state=2" },
	} {
		m := DefaultMapping()
		bad(&m)
		if m.Validate() == nil {
			t.Errorf("accepted %+v", m)
		}
	}
	for base, ok := range map[string]bool{"https://acme.service-now.com": true, "https://grc.acme.example:8443": true,
		"http://acme.service-now.com": false, "https://acme.service-now.com/": false, "https://ACME.service-now.com": false,
		"https://user@acme.service-now.com": false, "https://acme.service-now.com?x=1": false, "https://": false} {
		if (ValidBase(base) == nil) != ok {
			t.Errorf("ValidBase(%s) = %v", base, ValidBase(base))
		}
	}
}

// Values that would change an encoded query are refused before any call.
func TestQuerySafety(t *testing.T) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls++ }))
	defer srv.Close()
	c := &Client{Base: srv.URL, HTTP: srv.Client(), Map: DefaultMapping(), Source: "pqr"}
	for _, v := range [][2]string{{"v1^ORDERBYname", ""}, {"v1", "k^state=1"}, {"", ""}} {
		if err := c.Apply(context.Background(), v[0], Rating{Actions: []Action{{Key: v[1], Open: true}}}); !errors.Is(err, ErrPermanent) {
			t.Errorf("%q accepted: %v", v, err)
		}
	}
	c.Source = "pqr^x"
	if err := c.Apply(context.Background(), "v1", Rating{}); !errors.Is(err, ErrPermanent) {
		t.Errorf("source accepted: %v", err)
	}
	if calls != 0 {
		t.Errorf("%d calls made", calls)
	}
}

// The instance's hourly limit spreads a pass: at most half the limit in an
// hour.
func TestPacing(t *testing.T) {
	f, c, slept := setup(t, 250)
	f.rateLimit = 3600
	now := time.Date(2027, 9, 3, 9, 0, 0, 0, time.UTC)
	c.Now = func() time.Time { return now }
	c.Sleep = func(d time.Duration) { *slept = append(*slept, d); now = now.Add(d) }
	if _, err := c.Vendors(context.Background()); err != nil {
		t.Fatal(err)
	}
	// Three pages; after the first answer every call waits two seconds.
	if len(*slept) != 2 || (*slept)[0] != 2*time.Second {
		t.Errorf("waits %v", *slept)
	}
}

func TestClientCredentials(t *testing.T) {
	tokens, apiCalls := 0, 0
	var current string
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth_token.do", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.Form.Get("grant_type") != "client_credentials" || r.Form.Get("client_id") != "pqr-client" || r.Form.Get("client_secret") != "s3cret" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		tokens++
		current = "tok" + strings.Repeat("x", tokens)
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": current, "token_type": "Bearer", "expires_in": 1800})
	})
	mux.HandleFunc("/api/now/table/core_company", func(w http.ResponseWriter, r *http.Request) {
		apiCalls++
		if r.Header.Get("Authorization") != "Bearer "+current || apiCalls == 3 { // the third call: the token was revoked
			current = "revoked"
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-Total-Count", "0")
		_, _ = w.Write([]byte(`{"result":[]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	now := time.Date(2027, 9, 3, 9, 0, 0, 0, time.UTC)
	auth := &ClientCredentials{TokenURL: srv.URL + "/oauth_token.do", ClientID: "pqr-client", ClientSecret: "s3cret", HTTP: srv.Client(),
		Now: func() time.Time { return now }}
	c := &Client{Base: srv.URL, HTTP: srv.Client(), Map: DefaultMapping(), Source: "pqr", Auth: auth, Sleep: func(time.Duration) {}}
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if _, err := c.Vendors(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if tokens != 1 {
		t.Errorf("%d tokens for two calls within its life", tokens)
	}
	// A 401: one fresh token, and the call goes through.
	if _, err := c.Vendors(ctx); err != nil || tokens != 2 {
		t.Fatalf("after a 401: %v, %d tokens", err, tokens)
	}
	// Expiry: a new token.
	now = now.Add(31 * time.Minute)
	if _, err := c.Vendors(ctx); err != nil || tokens != 3 {
		t.Fatalf("after expiry: %v, %d tokens", err, tokens)
	}
	// Wrong credentials: an error that says so, without the secret.
	auth.ClientSecret, auth.token = "wrong", ""
	_, err := c.Vendors(ctx)
	if err == nil || strings.Contains(err.Error(), "wrong") || !strings.Contains(err.Error(), "refused the client credentials") {
		t.Errorf("wrong secret: %v", err)
	}
}

func TestSeal(t *testing.T) {
	key := SealKey([]byte("0123456789abcdef0123456789abcdef"))
	s, err := Seal(key, "tenant-a", "conn-1", "client-secret")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(s), "client-secret") {
		t.Fatal("not sealed")
	}
	if got, err := Open(key, "tenant-a", "conn-1", s); err != nil || got != "client-secret" {
		t.Fatalf("%q %v", got, err)
	}
	for _, w := range [][2]string{{"tenant-b", "conn-1"}, {"tenant-a", "conn-2"}} {
		if _, err := Open(key, w[0], w[1], s); err == nil {
			t.Errorf("opened as %v", w)
		}
	}
	other := SealKey([]byte("another stack's application key!"))
	if _, err := Open(other, "tenant-a", "conn-1", s); err == nil || !strings.Contains(err.Error(), "enter it again") {
		t.Errorf("another stack's key: %v", err)
	}
	if _, err := Seal(key, "t", "c", ""); err == nil {
		t.Error("an empty secret was sealed")
	}
}

func TestActions(t *testing.T) {
	items := []Item{{Kind: "finding", Code: "ROLE", Ref: "login.payroll.example:443"}, {Kind: "campaign"}, {Kind: "finding", Code: "ROLE", Ref: "login.payroll.example:443"}}
	a, open := Actions("S1", items, nil)
	if len(a) != 2 || len(open) != 2 || !a[0].Open || a[0].Key != ActionKey("S1", items[0]) || !keyRE.MatchString(a[0].Key) {
		t.Fatalf("%+v %v", a, open)
	}
	if ActionKey("S2", items[0]) == a[0].Key {
		t.Error("two suppliers share a key")
	}
	// The campaign is answered: its action is written closed, keeping its title.
	b, open2 := Actions("S1", items[:1], open)
	if len(b) != 2 || !b[0].Open || b[1].Open || b[1].Title != "" || len(open2) != 1 {
		t.Fatalf("%+v %v", b, open2)
	}
	if !SameKeys(open2, []string{ActionKey("S1", items[0])}) || SameKeys(open, open2) {
		t.Error("SameKeys")
	}
	if got := (Item{Kind: "finding", Code: "DNSSEC", Ref: "payroll.example", Detail: "RSA-1024\nkey"}).Title(); got != "PQC finding DNSSEC on payroll.example: RSA-1024 key" {
		t.Errorf("title %q", got)
	}
}
