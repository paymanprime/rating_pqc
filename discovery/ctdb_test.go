package discovery

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/paymanprime/rating_pqc/pki/ctsearch"
	"github.com/paymanprime/rating_pqc/store/storetest"
)

func TestDBCache(t *testing.T) {
	db := storetest.New(t)
	ctx := context.Background()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Query().Get("after") != "" {
			fmt.Fprint(w, "[]")
			return
		}
		fmt.Fprintf(w, `[{"id":"1","dns_names":["a.%s"],"issuer":{"pubkey_sha256":"ab"},"not_before":"2026-12-01T00:00:00Z","not_after":"2027-03-01T00:00:00Z"}]`, r.URL.Query().Get("domain"))
	}))
	defer srv.Close()
	cl, _ := ctsearch.New("key", "large")
	cl.BaseURL = srv.URL
	c := &DBCT{DB: db, Client: cl}
	r, err := c.Domain(ctx, "example.com")
	if err != nil || r.FromCache || r.Pages != 2 || len(r.Issuances) != 1 {
		t.Fatalf("first: %+v %v", r, err)
	}
	if ok, _ := IsCached(ctx, db, "example.com"); !ok {
		t.Fatal("not cached")
	}
	// A second client (the other worker) is served from the database.
	cl2, _ := ctsearch.New("key", "large")
	cl2.BaseURL = srv.URL
	r, err = (&DBCT{DB: db, Client: cl2}).Domain(ctx, "example.com")
	if err != nil || !r.FromCache || hits.Load() != 2 {
		t.Fatalf("second: from cache %v, %d requests, %v", r.FromCache, hits.Load(), err)
	}
}

func TestPlanBudget(t *testing.T) {
	db := storetest.New(t)
	ctx := context.Background()
	lim := ctsearch.Limits{WholeDomainPerHour: 10, SingleHostPerHour: 50}
	modes, err := Plan(ctx, db, []string{"a.com", "b.com", "c.com"}, lim)
	if err != nil || modes["a.com"] != ModeWhole {
		t.Fatalf("%v %v", modes, err)
	}
	if n, _ := Used(ctx, db, BudgetWhole); n != 6 {
		t.Fatalf("whole used %d", n)
	}
	// 3 more domains need 6 more whole-domain queries: over 10, so the fast
	// path (14 each = 42 single-host queries) is used.
	modes, _ = Plan(ctx, db, []string{"d.com", "e.com", "f.com"}, lim)
	if modes["d.com"] != ModeFastPath {
		t.Fatalf("second check: %v", modes)
	}
	// Three more: 6 whole-domain queries do not fit, nor do 42 single-host ones.
	modes, _ = Plan(ctx, db, []string{"g.com", "h.com", "i.com"}, lim)
	if modes["g.com"] != ModeNoCT {
		t.Fatalf("third check: %v", modes)
	}
	// Actual pages below the estimate give budget back.
	if err := Adjust(ctx, db, BudgetWhole, -4); err != nil {
		t.Fatal(err)
	}
	if n, _ := Used(ctx, db, BudgetWhole); n != 2 {
		t.Fatalf("after adjust %d", n)
	}
	if ok, _ := Reserve(ctx, db, BudgetWhole, 8, 10); !ok {
		t.Fatal("8 more fit under 10")
	}
	if ok, _ := Reserve(ctx, db, BudgetWhole, 1, 10); ok {
		t.Fatal("11 accepted")
	}
}
