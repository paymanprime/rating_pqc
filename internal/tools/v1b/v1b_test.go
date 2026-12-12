package v1b

import (
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/probe/codecprobe"
	"github.com/paymanprime/rating_pqc/probe/tlsprobe"
)

// TestWilson checks the plan's table of 95% Wilson intervals.
func TestWilson(t *testing.T) {
	for _, c := range []struct {
		x, n   int
		lo, hi float64
	}{
		{990, 1000, 98.17, 99.46}, {995, 1000, 98.83, 99.79}, {999, 1000, 99.44, 99.98}, {1000, 1000, 99.62, 100},
		{196, 200, 94.97, 99.22}, {198, 200, 96.43, 99.73}, {200, 200, 98.12, 100},
	} {
		lo, hi := Wilson(c.x, c.n)
		if math.Abs(100*lo-c.lo) > 0.005 || math.Abs(100*hi-c.hi) > 0.005 {
			t.Errorf("%d/%d: %.2f..%.2f, plan %.2f..%.2f", c.x, c.n, 100*lo, 100*hi, c.lo, c.hi)
		}
	}
	// 997 is the fewest agreeing hosts whose lower bound reaches 99%.
	if lo, _ := Wilson(996, 1000); lo >= 0.99 {
		t.Error("996 reaches 99%")
	}
	if lo, _ := Wilson(997, 1000); lo < 0.99 {
		t.Error("997 does not reach 99%")
	}
}

// TestParseSClient reads real OpenSSL 3.6.5 output, captured against
// s_server: a hybrid, a classical group, a retry, and no common group.
func TestParseSClient(t *testing.T) {
	for _, c := range []struct {
		file    string
		version string
		group   string
		hrr     bool
		fails   bool
	}{
		{"hybrid", "1.3", "X25519MLKEM768", false, false},
		{"x25519", "1.3", "X25519", false, false},
		{"retry", "1.3", "X25519MLKEM768", true, false},
		{"nogroup", "", "", false, true},
	} {
		b, err := os.ReadFile("testdata/" + c.file + ".txt")
		if err != nil {
			t.Fatal(err)
		}
		r := ParseSClient(string(b))
		if r.Version != c.version || r.Group != c.group || r.HRR != c.hrr || (r.Error != "") != c.fails {
			t.Errorf("%s: %+v", c.file, r)
		}
	}
}

func TestSample(t *testing.T) {
	var list []Ranked
	for i := 1; i <= 100000; i += 7 {
		list = append(list, Ranked{fmt.Sprintf("h%d.example", i), i})
	}
	ex := map[string]bool{"h8.example": true}
	s := Sample(list, ex, 42)
	n := map[string]int{}
	for _, e := range s {
		n[e.Stratum]++
		if e.Host == "h8.example" {
			t.Error("an excluded host was sampled")
		}
	}
	if n[StratumHigh] != 600 || n[StratumLow] != 900 {
		t.Errorf("strata: %v", n)
	}
	if again := Sample(list, ex, 42); again[0] != s[0] || again[999] != s[999] {
		t.Error("Sample is not deterministic for a seed")
	}
}

func result(host, stratum, region string, agree bool) HostResult {
	r := HostResult{Entry: Entry{Host: host, Stratum: stratum}, Region: region,
		P1a: P1aObs{Outcome: tlsprobe.OK, Version: "1.3", Group: "X25519MLKEM768"}, Ref: Ref{Version: "1.3", Group: "X25519MLKEM768"}}
	if !agree {
		r.Ref.Group = "X25519"
	}
	return r
}

func TestCompare(t *testing.T) {
	var sample []Entry
	var first []HostResult
	for i := 0; i < 1100; i++ { // 100 more than needed: the first 1,000 TLS 1.3 hosts count
		s := StratumHigh
		if i >= 450 {
			s = StratumLow
		}
		h := fmt.Sprintf("h%d.example", i)
		sample = append(sample, Entry{Host: h, Stratum: s})
		r := result(h, s, "us-east-1", i%100 != 7) // one disagreement in every hundred
		if i == 3 {
			r.P1a.Version = "1.2" // not TLS 1.3: left out
		}
		first = append(first, r)
	}
	o := Compare(sample, first, nil, nil)
	if o.Hosts != 1000 || o.Agreed != 990 || len(o.Persisting) != 10 || len(o.Unbinned) != 10 || o.Passed {
		t.Fatalf("unbinned: %+v", o)
	}
	// Two disagreements agree on both re-runs; the rest are binned, none E2.
	reruns := []HostResult{result("h7.example", StratumHigh, "us-east-1", true), result("h7.example", StratumHigh, "us-west-2", true),
		result("h107.example", StratumHigh, "us-east-1", true), result("h107.example", StratumHigh, "us-west-2", false)}
	var bins []Bin
	for _, h := range o.Persisting {
		bins = append(bins, Bin{Host: h, Bin: E1, Note: "both answers on repeat"})
	}
	o = Compare(sample, first, reruns, bins)
	if o.Agreed != 991 || len(o.Transient) != 1 || len(o.Persisting) != 9 || !o.Passed {
		t.Fatalf("binned: %+v", o)
	}
	bins[0].Bin = E2
	if o := Compare(sample, first, reruns, bins); o.Passed || len(o.E2) != 1 {
		t.Fatal("an E2 disagreement must block")
	}
}

// TestHarness runs the harness against an OpenSSL 3.6 s_server when
// PQR_OPENSSL names an OpenSSL 3.5 or later and PQR_V1B_SERVER a server's
// address:port that offers X25519MLKEM768. CI's OpenSSL is too old.
func TestHarness(t *testing.T) {
	bin, srv := os.Getenv("PQR_OPENSSL"), os.Getenv("PQR_V1B_SERVER")
	if bin == "" || srv == "" {
		t.Skip("set PQR_OPENSSL and PQR_V1B_SERVER")
	}
	ap := netip.MustParseAddrPort(srv)
	d := &net.Dialer{}
	dial := func(ctx context.Context, n, _ string) (net.Conn, error) { return d.DialContext(ctx, n, ap.String()) }
	h := &Harness{TLS: &tlsprobe.Prober{Dial: dial}, Codec: &codecprobe.Runner{Dial: dial}, OpenSSL: bin, Guard: allow{}, Region: "local",
		Acquire: func(context.Context, netip.Addr, string) (func(), error) { return func() {}, nil },
		Resolve: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{ap.Addr()}, nil }}
	h.sclientPort = ap.Port()
	r, err := h.Probe(context.Background(), Entry{Host: "lab.test"})
	if err != nil {
		t.Fatal(err)
	}
	if !r.Agrees() || r.P4 == "" || r.Drop == "" {
		t.Fatalf("%+v", r)
	}
	t.Logf("%+v", r)
}

type allow struct{}

func (allow) MayProbe(time.Time) bool               { return true }
func (allow) CheckName(string, time.Time) error     { return nil }
func (allow) CheckAddr(netip.Addr, time.Time) error { return nil }

func TestRadar(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"success": false, "errors": [{"message": "Authentication error"}], "result": {}}`))
			return
		}
		split := r.URL.Query().Get("host") == "b.example"
		fmt.Fprintf(w, `{"result": {"bugs": {"hrrFailure": false, "splitClientHello": %v, "unknownKeyshare": false}, "host": %q, "kex": 4588, "kexName": "X25519MLKEM768", "pq": true}, "success": true}`,
			split, r.URL.Query().Get("host")+":443")
	}))
	defer srv.Close()
	rd := Radar{Token: "tok", URL: srv.URL}
	a := rd.Check(context.Background(), "a.example")
	if a.Error != "" || !a.PQ || a.Kex != 4588 || a.Host != "a.example" {
		t.Fatalf("%+v", a)
	}
	if bad := (Radar{Token: "x", URL: srv.URL}).Check(context.Background(), "a.example"); bad.Error == "" {
		t.Error("a refused call was not reported")
	}
	ours := []HostResult{result("a.example", StratumHigh, "us-east-1", true), result("b.example", StratumHigh, "us-east-1", true)}
	ours[1].Drop = string(codecprobe.DropNone)
	rows := CompareRadar(ours, []RadarResult{a, rd.Check(context.Background(), "b.example")})
	if len(rows) != 2 || rows[0].Disagrees() || !rows[1].Disagrees() {
		t.Fatalf("%+v", rows)
	}
	if rep := RadarReport(rows); !strings.Contains(rep, "Split-ClientHello disagreements") || !strings.Contains(rep, "| b.example |") {
		t.Errorf("report:\n%s", rep)
	}
	if len(RadarPick(ours, 1, 3)) != 1 {
		t.Error("RadarPick")
	}
}

func TestKeysAndInputs(t *testing.T) {
	if k := InputKey("r1", PhaseFirst); k != "results-shadow/v1b-input/r1/first.json" {
		t.Error(k)
	}
	if k := ResultKey("r1", PhaseRerun, "us-west-2"); k != "results-shadow/v1b/r1/rerun-us-west-2.json" {
		t.Error(k)
	}
	dir := t.TempDir()
	tranco := filepath.Join(dir, "top.csv")
	if err := os.WriteFile(tranco, []byte("1,google.com\n2,Example.org\nbad,row\n3\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := readTranco(context.Background(), tranco)
	if err != nil || len(list) != 2 || list[1] != (Ranked{"Example.org", 2}) {
		t.Fatalf("readTranco = %v, %v", list, err)
	}
	panelJSON := filepath.Join(dir, "panel.json")
	if err := os.WriteFile(panelJSON, []byte(`[{"host":"A.example"},{"host":"b.example"}]`), 0o600); err != nil {
		t.Fatal(err)
	}
	lines := filepath.Join(dir, "hosts.txt")
	if err := os.WriteFile(lines, []byte("C.example\n\n d.example \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for f, want := range map[string][]string{panelJSON: {"a.example", "b.example"}, lines: {"c.example", "d.example"}} {
		got, err := readHosts(context.Background(), f)
		if err != nil || len(got) != len(want) {
			t.Fatalf("readHosts(%s) = %v, %v", f, got, err)
		}
		for _, h := range want {
			if !got[h] {
				t.Errorf("readHosts(%s) lacks %s", f, h)
			}
		}
	}
	if got := split(" a, ,b "); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Error(got)
	}
}

// TestRunAllStops: a stale deny list stops the run, keeping what was measured.
func TestRunAllStops(t *testing.T) {
	h := &Harness{Guard: stale{}, Region: "local"}
	got, err := RunAll(context.Background(), h, []Entry{{Host: "a.example"}, {Host: "b.example"}}, t.Logf)
	if err == nil || len(got) != 0 {
		t.Fatalf("RunAll = %v, %v", got, err)
	}
}

type stale struct{}

func (stale) MayProbe(time.Time) bool               { return false }
func (stale) CheckName(string, time.Time) error     { return nil }
func (stale) CheckAddr(netip.Addr, time.Time) error { return nil }
