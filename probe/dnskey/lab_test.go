package dnskey

import (
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/score"
)

// TestAgainstBIND runs against lab/dnssec/setup.sh: real zones signed by
// BIND, read through a validating BIND resolver (Stage 5 plan, Table "The
// DNSSEC reader against real zones"). Set PQR_DNSLAB=127.0.0.1:5302 to run
// it; PQR_REQUIRE_DNSLAB makes a missing lab a failure (CI).
func TestAgainstBIND(t *testing.T) {
	res := os.Getenv("PQR_DNSLAB")
	if res == "" {
		if os.Getenv("PQR_REQUIRE_DNSLAB") != "" {
			t.Fatal("PQR_REQUIRE_DNSLAB is set but PQR_DNSLAB is not")
		}
		t.Skip("PQR_DNSLAB not set; run lab/dnssec/setup.sh first")
	}
	want := map[string]struct {
		keys []score.Key // distinct keys expected, KSK and ZSK
		note string
	}{
		"a8short.test": {keys: []score.Key{{Alg: "rsa", Bits: 2048}, {Alg: "rsa", Bits: 1024}}},
		"a8.test":      {keys: []score.Key{{Alg: "rsa", Bits: 2048}}},
		"a13.test":     {keys: []score.Key{{Alg: "ecdsa", Param: "P-256"}}},
		"a14.test":     {keys: []score.Key{{Alg: "ecdsa", Param: "P-384"}}},
		"a15.test":     {keys: []score.Key{{Alg: "ed25519"}}},
		"a16.test":     {keys: []score.Key{{Alg: "ed448"}}},
		"roll.test":    {keys: []score.Key{{Alg: "rsa", Bits: 2048}, {Alg: "ecdsa", Param: "P-256"}}},
		"island.test":  {note: NoteIsland},
	}
	// RSA/SHA-1 zones need a BIND built to sign them; the lab says whether it could.
	if _, err := Lookup(res, "a5.test", 5*time.Second); err == nil {
		want["a5.test"] = struct {
			keys []score.Key
			note string
		}{keys: []score.Key{{Alg: "rsa", Bits: 2048, SHA1: true}}}
	} else {
		t.Logf("a5.test: %v (no RSA/SHA-1 zone in this lab)", err)
	}
	p, err := score.LookupProfile(score.DefaultProfile)
	if err != nil {
		t.Fatal(err)
	}
	asOf := time.Now()
	for zone, w := range want {
		r, err := Lookup(res, zone, 5*time.Second)
		if err != nil {
			t.Errorf("%s: %v", zone, err)
			continue
		}
		a, notes := Asset(r, "dnssec:"+zone, 0.3)
		if w.note != "" {
			if a != nil || len(notes) == 0 || notes[0] != w.note {
				t.Errorf("%s: want %s, got asset %v notes %v", zone, w.note, a, notes)
			} else {
				t.Logf("%-13s validated %-5v  %s", zone, r.Validated, notes[0])
			}
			continue
		}
		if a == nil {
			t.Errorf("%s: no asset: %v", zone, notes)
			continue
		}
		seen := map[score.Key]bool{}
		for _, k := range a.Keys {
			seen[k] = true
		}
		if len(seen) != len(w.keys) {
			t.Errorf("%s: keys %v, want %v", zone, a.Keys, w.keys)
		}
		for _, k := range w.keys {
			if !seen[k] {
				t.Errorf("%s: missing key %+v in %v", zone, k, a.Keys)
			}
		}
		// Score the zone as the only asset of a minimal snapshot: neutral, a penalty or a credit?
		a.ObservedAt = asOf
		s := score.Snapshot{ID: zone, AsOf: asOf, Assets: []score.Asset{*a}, Endpoints: []score.Endpoint{{ID: "e", Omega: 1, Attribution: 1,
			Declared: true, ObservedAt: asOf, KEX: &score.KEX{Protocol: "tls", Group: "X25519"}, Chain: []score.Key{{Alg: "rsa", Bits: 2048}}}}}
		m := score.Method11()
		m.B = 1
		with, err := score.Score(s, p, m)
		if err != nil {
			t.Fatal(err)
		}
		s.Assets = nil
		without, _ := score.Score(s, p, m)
		effect := "neutral"
		if with.Score < without.Score {
			effect = "penalty"
		} else if with.Score > without.Score {
			effect = "credit"
		}
		var ks []string
		for _, k := range w.keys {
			x := k.Alg
			if k.Param != "" {
				x += " " + k.Param
			}
			if k.Bits > 0 {
				x += fmt.Sprintf("-%d", k.Bits)
			}
			if k.SHA1 {
				x += "/SHA-1"
			}
			ks = append(ks, x)
		}
		t.Logf("%-13s validated %-5v  %d DNSKEYs  %-26s  method 1.1: %s", zone, r.Validated, len(r.Keys), strings.Join(ks, ", "), effect)
		if wantPenalty := zone == "a8short.test" || zone == "a5.test"; wantPenalty != (effect == "penalty") {
			t.Errorf("%s: effect %s", zone, effect)
		}
	}
	if _, err := Lookup(res, "bogus.test", 5*time.Second); err == nil || !strings.Contains(err.Error(), "rcode 2") {
		t.Errorf("bogus.test: want SERVFAIL, got %v", err)
	} else {
		t.Logf("bogus.test    %v (expired signatures)", err)
	}
}
