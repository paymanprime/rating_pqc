package region

import "testing"

func TestParse(t *testing.T) {
	c, err := Parse("eu", "us=https://app.pqr.example/, eu=https://eu.app.pqr.example")
	if err != nil || c.Local != "eu" || c.URLs["us"] != "https://app.pqr.example" || len(c.Regions()) != 2 {
		t.Fatalf("%+v %v", c, err)
	}
	if c, err := Parse("", ""); err != nil || c.Local != "us" {
		t.Errorf("default: %+v %v", c, err)
	}
	for _, bad := range [][2]string{{"ap", ""}, {"us", "eu=http://eu.example"}, {"us", "ap=https://x.example"}, {"us", "eu"}} {
		if _, err := Parse(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %q %q", bad[0], bad[1])
		}
	}
}

func TestKeyRegion(t *testing.T) {
	for id, want := range map[string]string{"eu0123456789abcdef012345": "eu", "us0123456789abcdef012345": "us",
		"0123456789abcdef01234567": "us", "e1e2f3a4b5c6d7e8f9a0b1c2": "us"} {
		if got := KeyRegion(id); got != want {
			t.Errorf("%s: %s, want %s", id, got, want)
		}
	}
}
