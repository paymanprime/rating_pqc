package cdnranges

import (
	"net/netip"
	"strings"
	"testing"
)

func TestParsersAndValidate(t *testing.T) {
	cf, err := ParseLines([]byte("173.245.48.0/20\n103.21.244.0/22\n\n2400:cb00::/32\n"))
	if err != nil || len(cf) != 3 {
		t.Fatal(err)
	}
	aws, err := ParseAWS([]byte(`{"prefixes":[{"ip_prefix":"13.32.0.0/15","service":"CLOUDFRONT"},{"ip_prefix":"3.5.140.0/22","service":"S3"}],
	  "ipv6_prefixes":[{"ipv6_prefix":"2600:9000::/28","service":"CLOUDFRONT"}]}`))
	if err != nil || len(aws) != 2 {
		t.Fatalf("aws %v %v", aws, err)
	}
	fa, err := ParseFastly([]byte(`{"addresses":["151.101.0.0/16"],"ipv6_addresses":["2a04:4e40::/32"]}`))
	if err != nil || len(fa) != 2 {
		t.Fatal(err)
	}
	gg, err := ParseGoogle([]byte(`{"prefixes":[{"ipv4Prefix":"8.8.4.0/24"},{"ipv6Prefix":"2001:4860::/32"}]}`))
	if err != nil || len(gg) != 2 {
		t.Fatal(err)
	}
	s := Set{"cloudflare": cf, "cloudfront": aws, "fastly": fa, "google": gg}
	if err := Validate(s, nil); err != nil {
		t.Fatal(err)
	}
	if s.Lookup(netip.MustParseAddr("151.101.1.69")) != "fastly" || s.Lookup(netip.MustParseAddr("1.1.1.1")) != "" {
		t.Error("lookup")
	}
	bad := Set{"cloudflare": append(cf, netip.MustParsePrefix("10.0.0.0/8")), "cloudfront": aws, "fastly": fa, "google": gg}
	if err := Validate(bad, nil); err == nil || !strings.Contains(err.Error(), "private or reserved") {
		t.Errorf("private: %v", err)
	}
	if err := Validate(Set{"cloudflare": cf[:1], "cloudfront": aws, "fastly": fa, "google": gg}, s); err == nil || !strings.Contains(err.Error(), "moved") {
		t.Errorf("change: %v", err)
	}
	if err := Validate(Set{"cloudflare": cf}, nil); err == nil {
		t.Error("missing providers accepted")
	}
	if _, err := ParseLines([]byte("10.0.0.1/8")); err == nil {
		t.Error("host bits accepted")
	}
}
