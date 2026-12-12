package connector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The starter kit's tests (X-09, Table "Connector against a simulated
// ServiceNow Table API"), and Stage 5's additions below them.

// fakeSN is enough of ServiceNow's Table API for the connector: encoded
// queries with = and ^, ORDERBY, paging with X-Total-Count, POST and PATCH,
// rows hidden by access controls after the limit is applied, and injected
// 429, 503 and 400 responses.
type fakeSN struct {
	mu       sync.Mutex
	tables   map[string]map[string]map[string]any
	next     int
	hidden   map[string]bool // vendor sys_ids an ACL hides
	throttle int             // next N writes get 429 Retry-After: 2
	fail503  int             // next N writes get 503
	reject   string          // vendor whose writes get 400
	writes   int
	// Stage 5 additions: an hourly limit to announce, and calls seen.
	rateLimit int
	queries   []string
}

func (f *fakeSN) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer test-token" {
		w.WriteHeader(401)
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/now/table/"), "/")
	t := f.tables[parts[0]]
	if t == nil {
		t = map[string]map[string]any{}
		f.tables[parts[0]] = t
	}
	if r.Method != "GET" {
		f.writes++
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		if f.throttle > 0 {
			f.throttle--
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(429)
			_, _ = w.Write([]byte(`{"error":{"message":"Rate limit exceeded"},"status":"failure"}`))
			return
		}
		if f.fail503 > 0 {
			f.fail503--
			w.WriteHeader(503)
			return
		}
		if body["vendor"] == f.reject {
			w.WriteHeader(400)
			return
		}
		id := ""
		if r.Method == "POST" {
			f.next++
			id = fmt.Sprintf("rec%05d", f.next)
			t[id] = map[string]any{"sys_id": id}
			w.WriteHeader(201)
		} else {
			id = parts[1]
		}
		for k, v := range body {
			t[id][k] = v
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"result": t[id]})
		return
	}
	q := r.URL.Query()
	f.queries = append(f.queries, q.Get("sysparm_query"))
	conds := map[string]string{}
	for _, c := range strings.Split(q.Get("sysparm_query"), "^") {
		if k, v, ok := strings.Cut(c, "="); ok {
			conds[k] = v
		}
	}
	var ids []string
	for id, row := range t {
		ok := true
		for k, v := range conds {
			ok = ok && fmt.Sprint(row[k]) == v
		}
		if ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	limit, _ := strconv.Atoi(q.Get("sysparm_limit"))
	off, _ := strconv.Atoi(q.Get("sysparm_offset"))
	w.Header().Set("X-Total-Count", strconv.Itoa(len(ids)))
	var out []map[string]any
	for i := off; i < len(ids) && i < off+limit; i++ {
		if !f.hidden[ids[i]] { // the limit was applied before the ACL
			out = append(out, t[ids[i]])
		}
	}
	if f.rateLimit > 0 {
		w.Header().Set("X-RateLimit-Limit", strconv.Itoa(f.rateLimit))
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"result": out})
}

func setup(t *testing.T, n int) (*fakeSN, *Client, *[]time.Duration) {
	f := &fakeSN{tables: map[string]map[string]map[string]any{"core_company": {}}, hidden: map[string]bool{}}
	for i := 0; i < n; i++ {
		id := fmt.Sprintf("v%04d", i)
		f.tables["core_company"][id] = map[string]any{"sys_id": id, "name": fmt.Sprintf("Vendor %d", i),
			"website": fmt.Sprintf("https://www.s%d.example/about", i), "vendor": "true"}
		if i%37 == 5 {
			f.hidden[id] = true
		}
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	var slept []time.Duration
	c := &Client{Base: srv.URL, HTTP: srv.Client(), Map: DefaultMapping(), Source: "pqr", PageSize: 100, MaxTries: 5,
		Auth: AuthFunc(func(_ context.Context, r *http.Request) error {
			r.Header.Set("Authorization", "Bearer test-token")
			return nil
		}),
		Sleep: func(d time.Duration) { slept = append(slept, d) }}
	return f, c, &slept
}

func TestVendorsPaging(t *testing.T) {
	f, c, _ := setup(t, 250)
	v, err := c.Vendors(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	visible := 250 - len(f.hidden)
	// What a client that stops at the first short page would have read.
	naive := 0
	for off := 0; off < 250; off += 100 {
		page := 0
		for i := off; i < off+100 && i < 250; i++ {
			if !f.hidden[fmt.Sprintf("v%04d", i)] {
				page++
			}
		}
		naive += page
		if page < 100 {
			break
		}
	}
	t.Logf("250 vendors, %d hidden by access controls: connector read %d; a client stopping at the first short page would read %d", len(f.hidden), len(v), naive)
	if len(v) != visible || naive >= visible {
		t.Errorf("read %d of %d visible", len(v), visible)
	}
}

func TestMatch(t *testing.T) {
	vendors := []Vendor{
		{"a", "Payroll", "https://www.payroll.example/about"},
		{"b", "Payroll EU", "payroll.example"},
		{"c", "Lookalike", "https://payroll.example.evil.test"},
		{"d", "Shared CDN", "https://cdn.shared.example"},
		{"e", "No site", ""},
		{"f", "Files", "HTTPS://Files.Example.COM./x"},
	}
	sup := map[string][]string{"s1": {"payroll.example"}, "s2": {"shared.example"}, "s3": {"shared.example"}, "s4": {"files.example.com"}}
	pairs, review := Match(vendors, sup)
	if pairs["a"] != "s1" || pairs["b"] != "s1" || pairs["f"] != "s4" || len(pairs) != 3 || len(review) != 3 {
		t.Errorf("pairs %v review %v", pairs, review)
	}
}

func TestSync(t *testing.T) {
	f, c, slept := setup(t, 40)
	f.throttle, f.fail503, f.reject = 1, 1, "v0007"
	sup, latest := map[string][]string{}, map[string]Rating{}
	asOf := time.Date(2027, 9, 1, 6, 0, 0, 0, time.UTC)
	for i := 0; i < 40; i++ {
		id := fmt.Sprintf("S%d", i)
		sup[id] = []string{fmt.Sprintf("s%d.example", i)}
		latest[id] = Rating{Supplier: id, Seq: 10, Score: 40 + float64(i)/2, Band: "D", Triage: "T2", Method: "1.1.0", Profile: "cnsa-aligned@1.1.0",
			AsOf: asOf, Actions: []Action{{Key: id + "-chain", Title: "Replace the P-256 issuing CA on login", Open: true}}}
	}
	applied := map[string]int64{}
	review, dead, err := c.Sync(context.Background(), sup, latest, applied)
	if err != nil {
		t.Fatal(err)
	}
	scores, issues := len(f.tables["sn_vdr_risk_asmt_security_score"]), len(f.tables["sn_vdr_risk_asmt_issue"])
	visible := 40 - len(f.hidden)
	t.Logf("first pass: %d vendors visible, %d applied, %d dead-lettered (%v), %d to review; %d score and %d issue records; waits %v; %d calls",
		visible, len(applied), len(dead), dead["v0007"], len(review), scores, issues, *slept, c.Calls)
	if len(applied) != visible-1 || len(dead) != 1 || scores != visible-1 || issues != visible-1 {
		t.Errorf("first pass wrong")
	}
	if len(*slept) < 2 || (*slept)[0] != 2*time.Second {
		t.Errorf("Retry-After not honoured: %v", *slept)
	}
	// Replay with the same state: nothing written.
	w0 := f.writes
	_, _, _ = c.Sync(context.Background(), sup, latest, applied)
	if f.writes != w0 {
		t.Errorf("replay wrote %d times", f.writes-w0)
	}
	// Our state lost: everything rewritten in place, no duplicates.
	_, _, _ = c.Sync(context.Background(), sup, latest, map[string]int64{})
	if len(f.tables["sn_vdr_risk_asmt_security_score"]) != scores || len(f.tables["sn_vdr_risk_asmt_issue"]) != issues {
		t.Error("replay without state created duplicates")
	}
	// A newer rating closes the action and moves the band; a stale one is ignored.
	r := latest["S3"]
	r.Seq, r.Band, r.Actions[0].Open = 11, "C", false
	latest["S3"] = r
	_, _, _ = c.Sync(context.Background(), sup, latest, applied)
	r.Seq, r.Band = 9, "E"
	latest["S3"] = r
	_, _, _ = c.Sync(context.Background(), sup, latest, applied)
	for _, row := range f.tables["sn_vdr_risk_asmt_security_score"] {
		if row["vendor"] == "v0003" && row["rating"] != "C" {
			t.Errorf("vendor v0003 band %v, want C", row["rating"])
		}
	}
	for _, row := range f.tables["sn_vdr_risk_asmt_issue"] {
		if row["vendor"] == "v0003" && row["state"] != "closed" {
			t.Errorf("issue not closed: %v", row)
		}
	}
}
