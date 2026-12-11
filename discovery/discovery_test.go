package discovery

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/discovery/dnsq"
	"github.com/paymanprime/rating_pqc/pki/cdnranges"
	"github.com/paymanprime/rating_pqc/pki/ctsearch"
	"github.com/paymanprime/rating_pqc/probe/guard"
)

var now = time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)

type fakeCT struct {
	whole  map[string]ctsearch.Result
	single map[string]ctsearch.Result
	err    error
	calls  []string
}

func (f *fakeCT) Domain(_ context.Context, d string) (ctsearch.Result, error) {
	f.calls = append(f.calls, "whole:"+d)
	if f.err != nil {
		return ctsearch.Result{}, f.err
	}
	return f.whole[d], nil
}

func (f *fakeCT) Host(_ context.Context, h string) (ctsearch.Result, error) {
	f.calls = append(f.calls, "host:"+h)
	if f.err != nil {
		return ctsearch.Result{}, f.err
	}
	return f.single[h], nil
}

type fakeDNS map[string]dnsq.Answer

func (f fakeDNS) Lookup(_ context.Context, n string) (dnsq.Answer, error) {
	if a, ok := f[n]; ok {
		return a, nil
	}
	if strings.HasPrefix(n, "gone") {
		return dnsq.Answer{Name: n, NX: true}, nil
	}
	return dnsq.Answer{Name: n, V4: []netip.Addr{netip.MustParseAddr("45.33.10.10")}}, nil
}

type fakeGuard struct{ names map[string]bool }

func (g fakeGuard) CheckName(n string) error {
	if g.names[n] {
		return errors.New("opted out")
	}
	return nil
}
func (fakeGuard) CheckAddr(a netip.Addr) error { return guard.Check(a) }

func issuer(i int) ctsearch.Issuer {
	cls := "ecdsa-p384"
	if i == 5 {
		cls = "ecdsa-p256" // the stray P-256 issuer the coverage rule exists for
	}
	return ctsearch.Issuer{PubkeySHA256: fmt.Sprintf("%064x", i+1), KeyClass: cls, FriendlyName: fmt.Sprintf("CA %d", i)}
}

// replay is T-03's data: 300 names over 6 issuers for one domain. Issuer 5
// issued only three old certificates, so by score alone it would never make
// the top 25.
func replay() ctsearch.Result {
	var iss []ctsearch.Issuance
	for n := 0; n < 300; n++ {
		i, age := n%5, 10
		if n >= 297 {
			i, age = 5, 400
		}
		iss = append(iss, ctsearch.Issuance{ID: fmt.Sprint(n), DNSNames: []string{fmt.Sprintf("host%03d.example.com", n), "*.example.com"},
			Issuer: issuer(i), NotBefore: now.AddDate(0, 0, -age), NotAfter: now.AddDate(0, 3, 0)})
	}
	return ctsearch.Result{Issuances: iss, Pages: 10, Truncated: true}
}

func TestT03Discovery(t *testing.T) {
	ct := &fakeCT{whole: map[string]ctsearch.Result{"example.com": replay()}}
	d := &Discoverer{CT: ct, DNS: fakeDNS{}, Guard: fakeGuard{}, Now: func() time.Time { return now }}
	l := Line{No: 1, Name: "example.com", Kind: "domain", Domain: "example.com"}
	o, err := d.Discover(context.Background(), l, ModeWhole)
	if err != nil {
		t.Fatal(err)
	}
	if len(o.Endpoints) != MaxPerDomain {
		t.Fatalf("%d endpoints kept", len(o.Endpoints))
	}
	issuers := map[string]bool{}
	for _, e := range o.Endpoints {
		if e.IssuerSPKI != "" {
			issuers[e.IssuerSPKI] = true
		}
	}
	if len(issuers) != 6 {
		t.Errorf("%d of 6 issuers represented", len(issuers))
	}
	// Apex and www first; then the 22 newest hosts of equal score in name
	// order, the coverage host last.
	if o.Endpoints[0].Host != "example.com" || o.Endpoints[1].Host != "www.example.com" {
		t.Errorf("first two: %s %s", o.Endpoints[0].Host, o.Endpoints[1].Host)
	}
	var names []string
	for _, e := range o.Endpoints[2:24] {
		names = append(names, e.Host)
	}
	if !sort.StringsAreSorted(names) || names[0] != "host000.example.com" {
		t.Errorf("ties not broken by name: %v", names[:3])
	}
	if last := o.Endpoints[24]; last.IssuerClass != "ecdsa-p256" || last.Host != "host297.example.com" {
		t.Errorf("coverage host: %+v", last)
	}
	if !o.Truncated || !strings.Contains(strings.Join(o.Note(l), "\n"), "page cap") {
		t.Errorf("truncation not noted: %v", o.Note(l))
	}
	if o.WholePages != 10 || len(ct.calls) != 1 {
		t.Errorf("pages %d calls %v", o.WholePages, ct.calls)
	}
}

func TestScore(t *testing.T) {
	d := "example.com"
	for _, c := range []struct {
		c    Candidate
		want float64
	}{
		{Candidate{Host: "example.com", Typed: true}, 1500},
		{Candidate{Host: "www.example.com"}, 500},
		{Candidate{Host: "api.example.com", HasCert: true, NotBefore: now}, 300},
		{Candidate{Host: "x.example.com", HasCert: true, NotBefore: now.AddDate(0, 0, -90)}, 100 / math.E},
		{Candidate{Host: "app.example.com", Typed: true}, 1200},
	} {
		if got := Score(c.c, d, now); math.Abs(got-c.want) > 1e-9 {
			t.Errorf("%s: %v, want %v", c.c.Host, got, c.want)
		}
	}
}

func TestAllocate(t *testing.T) {
	counts := map[string]int{"small.com": 3}
	for i := 0; i < 30; i++ {
		counts[fmt.Sprintf("d%02d.com", i)] = 25
	}
	got := Allocate(counts, MaxPerCheck)
	sum := 0
	for d, n := range got {
		sum += n
		if n > counts[d] || n < min(counts[d], MinPerDomain) {
			t.Errorf("%s: %d of %d", d, n, counts[d])
		}
	}
	if sum != MaxPerCheck || got["small.com"] != 3 {
		t.Errorf("sum %d, small %d", sum, got["small.com"])
	}
	if got := Allocate(map[string]int{"a.com": 10}, MaxPerCheck); got["a.com"] != 10 {
		t.Errorf("under the cap: %v", got)
	}
}

func TestModes(t *testing.T) {
	single := map[string]ctsearch.Result{}
	for _, n := range FastPathNames("acme.com") {
		single[n] = ctsearch.Result{Pages: 1, Issuances: []ctsearch.Issuance{{ID: n, DNSNames: []string{n, "other.acme.com"},
			Issuer: issuer(0), NotBefore: now.AddDate(0, 0, -1), NotAfter: now.AddDate(0, 1, 0)}}}
	}
	if len(FastPathNames("acme.com")) != 14 {
		t.Fatal("fast path is 14 names")
	}
	dns := fakeDNS{
		"vpn.acme.com": {V4: []netip.Addr{netip.MustParseAddr("10.1.2.3")}},
		"my.acme.com":  {V4: []netip.Addr{netip.MustParseAddr("13.32.1.1")}, CNAMEs: []string{"d1.cloudfront.net"}},
		"sso.acme.com": {V4: []netip.Addr{netip.MustParseAddr("45.33.10.11")}, CNAMEs: []string{"sso.acme.com.edgekey.net", "e1.a.akamaiedge.net"}},
	}
	set := cdnranges.Set{"cloudfront": {netip.MustParsePrefix("13.32.0.0/15")}}
	ct := &fakeCT{single: single}
	d := &Discoverer{CT: ct, DNS: dns, CDN: set, Guard: fakeGuard{}, Now: func() time.Time { return now }}
	l := Line{No: 2, Name: "acme.com", Kind: "domain", Domain: "acme.com"}
	o, err := d.Discover(context.Background(), l, ModeFastPath)
	if err != nil {
		t.Fatal(err)
	}
	hosts := map[string]Endpoint{}
	for _, e := range o.Endpoints {
		hosts[e.Host] = e
	}
	if len(o.Endpoints) != 13 || hosts["other.acme.com"].Host != "" || hosts["vpn.acme.com"].Host != "" {
		t.Errorf("fast path kept %d: %v", len(o.Endpoints), o.Endpoints)
	}
	if o.SinglePages != 14 || len(o.Refused) != 1 || o.Refused[0] != "vpn.acme.com" {
		t.Errorf("pages %d refused %v", o.SinglePages, o.Refused)
	}
	if e := hosts["my.acme.com"]; e.Edge != "cloudfront" || !e.InCDN {
		t.Errorf("edge by range: %+v", e)
	}
	if e := hosts["sso.acme.com"]; e.Edge != "akamai" || e.InCDN {
		t.Errorf("edge by CNAME: %+v", e)
	}

	// Certificate search down: apex and www only, noted.
	ct.err = errors.New("HTTP 503")
	o, _ = d.Discover(context.Background(), l, ModeWhole)
	if o.Mode != ModeNoCT || len(o.Endpoints) != 2 || !strings.Contains(strings.Join(o.Note(l), " "), "unavailable") {
		t.Errorf("no CT: mode %s, %d endpoints, %v", o.Mode, len(o.Endpoints), o.Note(l))
	}

	// A typed host: only that host; a missing one is noted.
	ct.err = nil
	o, _ = d.Discover(context.Background(), Line{No: 3, Name: "login.acme.com", Kind: "host", Domain: "acme.com"}, ModeWhole)
	if len(o.Endpoints) != 1 || o.Endpoints[0].Host != "login.acme.com" || !o.Endpoints[0].Typed || o.Endpoints[0].IssuerSPKI == "" {
		t.Errorf("host line: %+v", o.Endpoints)
	}
	o, _ = d.Discover(context.Background(), Line{No: 4, Name: "gone.acme.com", Kind: "host", Domain: "acme.com"}, ModeWhole)
	if len(o.Endpoints) != 0 || len(o.NotFound) != 1 {
		t.Errorf("missing host: %+v %v", o.Endpoints, o.NotFound)
	}
	// An opted-out typed host is listed as such and never resolved.
	d.Guard = fakeGuard{names: map[string]bool{"login.acme.com": true}}
	o, _ = d.Discover(context.Background(), Line{No: 5, Name: "login.acme.com", Kind: "host", Domain: "acme.com"}, ModeWhole)
	if len(o.Endpoints) != 1 || !o.Endpoints[0].OptedOut {
		t.Errorf("opted out: %+v", o.Endpoints)
	}
}
