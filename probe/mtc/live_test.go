package mtc

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// TestLive is X-05 against real endpoints (the nightly standing test): every
// endpoint in PQR_MTC_OFFER (host:port, comma-separated) offers an MTC to
// the configured trust anchors (PQR_MTC), and none in PQR_MTC_NONE does.
// Without them it is skipped: the code point and the test endpoints are
// configuration, known only once published (docs/stage5/decisions.md).
func TestLive(t *testing.T) {
	cfg, err := ParseConfig(os.Getenv("PQR_MTC"))
	if err != nil {
		t.Fatal(err)
	}
	offer, none := split(os.Getenv("PQR_MTC_OFFER")), split(os.Getenv("PQR_MTC_NONE"))
	if !cfg.Configured() || len(offer)+len(none) == 0 {
		t.Skip("PQR_MTC and PQR_MTC_OFFER or PQR_MTC_NONE not set")
	}
	for _, list := range []struct {
		addrs []string
		want  bool
	}{{offer, true}, {none, false}} {
		for _, a := range list.addrs {
			host, _, err := net.SplitHostPort(a)
			if err != nil {
				t.Fatalf("%s: %v", a, err)
			}
			r, err := Detect(cfg, TCPDialer(a, host, cfg, 15*time.Second))
			if err != nil {
				t.Errorf("%s: %v", a, err)
				continue
			}
			if r.Found() != list.want {
				t.Errorf("%s: MTC found %v, want %v (%+v)", a, r.Found(), list.want, r)
			} else {
				t.Logf("%s: MTC found %v", a, r.Found())
			}
		}
	}
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}
