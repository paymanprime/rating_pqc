package evidence

import (
	"fmt"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/discovery/normalise"
)

func TestParseImport(t *testing.T) {
	in := "\xef\xbb\xbfName,Domain,Tier,Endpoints,Service\n" +
		"Payroll,https://API.Payroll-Co.com/login,1,api.payroll-co.com;sftp.payroll-co.com:22/ssh;mx1.payroll-co.com:25,software\n" +
		"Payroll again,www.payroll-co.com,3,files.payroll-co.com,hardware\n" +
		"Ledger,ledger-ltd.co.uk,2,,\n" +
		"Bücher,bücher.de,4,,\n" +
		"Bad tier,tier.com,5,,\n" +
		"Address,192.0.2.1,1,,\n" +
		"Internal,intranet.corp,1,,\n" +
		"Suffix,co.uk,1,,\n" +
		"Bad endpoint,okay.com,1,10.0.0.1,\n" +
		"Bad service,okay2.com,1,,cloud\n" +
		",,,,\n"
	rows, problems, err := ParseImport([]byte(in), normalise.PSL)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 3 {
		t.Fatalf("%d rows: %+v", len(rows), rows)
	}
	p := rows[0]
	if p.Domain != "payroll-co.com" || p.Tier != 1 || p.Kind != "mixed" || len(p.Lines) != 2 || len(p.Declared) != 4 {
		t.Fatalf("merged row %+v", p)
	}
	want := map[string]Declared{
		"api.payroll-co.com":   {Host: "api.payroll-co.com", Port: 443, Protocol: "tls", Role: "data"},
		"sftp.payroll-co.com":  {Host: "sftp.payroll-co.com", Port: 22, Protocol: "ssh", Role: "data"},
		"mx1.payroll-co.com":   {Host: "mx1.payroll-co.com", Port: 25, Protocol: "smtp", Role: "mail"},
		"files.payroll-co.com": {Host: "files.payroll-co.com", Port: 443, Protocol: "tls", Role: "data"},
	}
	for _, d := range p.Declared {
		if want[d.Host] != d {
			t.Errorf("declared %+v, want %+v", d, want[d.Host])
		}
	}
	if rows[1].Domain != "ledger-ltd.co.uk" || rows[1].Kind != "software" {
		t.Errorf("ledger %+v", rows[1])
	}
	if rows[2].Domain != "xn--bcher-kva.de" {
		t.Errorf("IDN %+v", rows[2])
	}
	reasons := map[string]bool{}
	for _, pr := range problems {
		reasons[strings.SplitN(pr.Raw, ",", 2)[0]] = true
	}
	for _, n := range []string{"Bad tier", "Address", "Internal", "Suffix", "Bad endpoint", "Bad service"} {
		if !reasons[n] {
			t.Errorf("%s was not refused: %+v", n, problems)
		}
	}
	if _, _, err := ParseImport([]byte("name,tier\nx,1\n"), normalise.PSL); err == nil {
		t.Error("a file without a domain column was accepted")
	}
	if rows, _, err := ParseImport([]byte(TemplateCSV), normalise.PSL); err != nil || len(rows) != 2 {
		t.Errorf("template: %v %v", rows, err)
	}
}

func TestDeclaredProtocol(t *testing.T) {
	for in, want := range map[string]string{
		"a.payroll-co.com:22":        "a.payroll-co.com:22/ssh",
		"a.payroll-co.com:22/tls":    "a.payroll-co.com:22/tls", // explicit beats the port's default
		"a.payroll-co.com/ssh":       "a.payroll-co.com:22/ssh",
		"a.payroll-co.com:2525/smtp": "a.payroll-co.com:2525/smtp",
		"a.payroll-co.com":           "a.payroll-co.com:443/tls",
	} {
		d, err := parseDeclared(in, normalise.PSL)
		if got := fmt.Sprintf("%s:%d/%s", d.Host, d.Port, d.Protocol); err != nil || got != want {
			t.Errorf("%s: %s %v, want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"#000", "a.payroll-co.com/http", "a.payroll-co.com:0", "10.0.0.1:443"} {
		if _, err := parseDeclared(in, normalise.PSL); err == nil {
			t.Errorf("%s accepted", in)
		}
	}
}

func TestRoleAndWeights(t *testing.T) {
	for host, want := range map[string]string{"api.x.com": "data", "login.x.com": "auth", "www.x.com": "marketing",
		"x.com": "marketing", "portal.x.com": "portal", "admin.x.com": "admin", "edge7.x.com": "portal"} {
		if got := RoleFor(host, "tls"); got != want {
			t.Errorf("RoleFor(%s) = %s, want %s", host, got, want)
		}
	}
	if Omega("data") != 1 || Omega("auth") != 0.6 || Omega("mail") != 0.3 || Omega("marketing") != 0.1 {
		t.Error("role weights")
	}
	if Attribution("declared") != 1 || Attribution("own") != 0.9 || Attribution("alias") != 0.7 || Attribution("shared") != 0.5 {
		t.Error("attribution")
	}
}
