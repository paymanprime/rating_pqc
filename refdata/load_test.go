package refdata

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

func TestLoadAfterRuns(t *testing.T) {
	ctx := context.Background()
	store := DirStore{t.TempDir()}
	if _, _, err := LoadRootStore(ctx, store); !errors.Is(err, ErrNoGoodCopy) {
		t.Fatalf("empty store: %v", err)
	}
	r := &Runner{Store: store, Fetch: storeFixture(t), Metrics: &metrics{}}
	if _, err := r.Run(ctx, ChromeRootStore{Base: "https://gitiles.test/src"}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Run(ctx, CDNRanges{}); err != nil {
		t.Fatal(err)
	}
	snap, lg, err := LoadRootStore(ctx, store)
	if err != nil || lg.UpstreamID != commit || len(snap.Anchors) < 50 {
		t.Fatalf("%v %+v", err, lg)
	}
	for _, a := range snap.Anchors {
		if a.Cert == nil {
			t.Fatalf("anchor %s has no certificate", a.SHA256)
		}
	}
	set, _, err := LoadCDNRanges(ctx, store)
	if err != nil || set.Lookup(mustAddr("151.101.1.1")) != "fastly" {
		t.Fatalf("CDN ranges: %v %v", err, set)
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
