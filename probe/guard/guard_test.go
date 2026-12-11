package guard

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"
)

func TestPayloads(t *testing.T) {
	refuse := []string{"127.0.0.1", "127.1.2.3", "::1", "::", "0.0.0.0", "10.1.2.3", "172.31.255.255",
		"192.168.1.1", "100.64.0.1", "169.254.169.254", "198.18.0.1", "192.0.2.10", "203.0.113.53",
		"224.0.0.1", "239.255.255.250", "255.255.255.255", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
		"::ffff:10.0.0.1", "64:ff9b::7f00:1", "64:ff9b:1::a00:1", "2002:7f00:1::", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"fd00:ec2::254", "fe80::1", "fc00::1", "ff02::1", "2001:db8::1", "3fff::1", "100::1"}
	allow := []string{"8.8.8.8", "1.1.1.1", "151.101.1.69", "2606:4700:4700::1111", "2a00:1450:4001:80b::200e"}
	for _, s := range refuse {
		if err := Check(netip.MustParseAddr(s)); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: allowed, want refused", s)
		}
	}
	for _, s := range allow {
		if err := Check(netip.MustParseAddr(s)); err != nil {
			t.Errorf("%s: %v", s, err)
		}
	}
	vpc := netip.MustParsePrefix("54.0.0.0/8")
	if err := Check(netip.MustParseAddr("54.1.2.3"), vpc); err == nil {
		t.Error("extra prefix not applied")
	}
	t.Logf("%d refused, %d allowed", len(refuse), len(allow))
}

// TestDialerRefusesAfterResolution: a name that resolves to loopback is refused
// at connect time even though nothing checked it before dialling.
func TestDialerRefusesAfterResolution(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer ln.Close()
	d := net.Dialer{Timeout: 2 * time.Second, Control: Control()}
	_, err = d.DialContext(context.Background(), "tcp", ln.Addr().String())
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("dial to %s: %v, want refusal", ln.Addr(), err)
	}
}
