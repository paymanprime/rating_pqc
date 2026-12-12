package evidence

import (
	"bytes"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/paymanprime/rating_pqc/discovery/normalise"
)

// Import limits.
const (
	MaxImportRows  = 2000
	MaxImportBytes = 2 << 20
)

// Declared is an endpoint the buyer's own systems send data to: a_e = 1.
type Declared struct {
	Host     string
	Port     int
	Protocol string // tls, ssh or smtp
	Role     string // data, auth, portal, admin, mail, marketing
}

// Row is one supplier after normalisation.
type Row struct {
	Lines    []int // input lines merged into it
	Name     string
	Domain   string // registrable domain
	Tier     int
	Kind     string // service kind, for applicability
	Declared []Declared
	Warnings []string
}

// Problem is a refused input line and why.
type Problem struct {
	Line   int
	Raw    string
	Reason string
}

// TemplateCSV is the import template a buyer downloads.
const TemplateCSV = "name,domain,tier,endpoints,service\n" +
	"Payroll Co,payroll-co.com,1,api.payroll-co.com;sftp.payroll-co.com:22/ssh,software\n" +
	"Ledger Ltd,ledger-ltd.co.uk,2,,software\n"

// ParseImport is C's normalisation (Stage 3 plan, "Import"): each domain is
// lower-cased, converted to its ASCII form and reduced to its registrable
// domain using the Public Suffix List; addresses and internal names are
// refused; duplicates are merged; declared endpoints are kept with a_e = 1.
// reg is normalise.PSL in production.
func ParseImport(data []byte, reg normalise.Registrable) ([]Row, []Problem, error) {
	if len(data) > MaxImportBytes {
		return nil, nil, fmt.Errorf("the file is larger than %d bytes", MaxImportBytes)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")) // a spreadsheet's byte-order mark
	r := csv.NewReader(bytes.NewReader(data))
	r.FieldsPerRecord = -1
	r.TrimLeadingSpace = true
	header, err := r.Read()
	if err != nil {
		return nil, nil, errors.New("the file has no header row: name,domain,tier,endpoints,service")
	}
	col := map[string]int{}
	for i, h := range header {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	if _, ok := col["domain"]; !ok {
		return nil, nil, errors.New("the header has no domain column")
	}
	if _, ok := col["tier"]; !ok {
		return nil, nil, errors.New("the header has no tier column")
	}
	get := func(rec []string, name string) string {
		if i, ok := col[name]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	byDomain := map[string]*Row{}
	var problems []Problem
	line := 1
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		line++
		if err != nil {
			problems = append(problems, Problem{Line: line, Reason: "not a CSV row: " + err.Error()})
			continue
		}
		if line-1 > MaxImportRows {
			return nil, nil, fmt.Errorf("more than %d suppliers in one file", MaxImportRows)
		}
		raw := strings.Join(rec, ",")
		if strings.TrimSpace(raw) == "" {
			continue
		}
		dom := get(rec, "domain")
		n := normalise.Normalise(dom, reg)
		if n.Kind == normalise.Rejected {
			problems = append(problems, Problem{line, raw, n.Reason})
			continue
		}
		if n.Kind == normalise.Skip || n.Name == "" {
			problems = append(problems, Problem{line, raw, "no domain"})
			continue
		}
		regd, err := reg(n.Name)
		if err != nil {
			problems = append(problems, Problem{line, raw, "not a registrable domain: " + err.Error()})
			continue
		}
		tier, err := strconv.Atoi(get(rec, "tier"))
		if err != nil || tier < 1 || tier > 4 {
			problems = append(problems, Problem{line, raw, "tier must be 1 (critical) to 4"})
			continue
		}
		kind := strings.ToLower(get(rec, "service"))
		if kind == "" {
			kind = "software"
		}
		if !contains(ServiceKinds, kind) {
			problems = append(problems, Problem{line, raw, "service must be software, hardware or mixed"})
			continue
		}
		var decl []Declared
		var bad string
		for _, e := range strings.FieldsFunc(get(rec, "endpoints"), func(r rune) bool { return r == ';' || r == ' ' }) {
			d, err := parseDeclared(e, reg)
			if err != nil {
				bad = fmt.Sprintf("endpoint %q: %v", e, err)
				break
			}
			decl = append(decl, d)
		}
		if bad != "" {
			problems = append(problems, Problem{line, raw, bad})
			continue
		}
		name := get(rec, "name")
		if name == "" {
			name = regd
		}
		row := byDomain[regd]
		if row == nil {
			row = &Row{Name: name, Domain: regd, Tier: tier, Kind: kind}
			byDomain[regd] = row
		} else {
			// Duplicates merge: the more critical tier wins, endpoints are joined.
			row.Warnings = append(row.Warnings, fmt.Sprintf("line %d merged with line %d (same registrable domain)", line, row.Lines[0]))
			if tier < row.Tier {
				row.Tier = tier
			}
			if row.Kind != kind {
				row.Kind = "mixed"
			}
		}
		if n.Name != regd {
			row.Warnings = append(row.Warnings, fmt.Sprintf("line %d: %s reduced to %s", line, n.Name, regd))
		}
		row.Lines = append(row.Lines, line)
		for _, d := range decl {
			dup := false
			for _, x := range row.Declared {
				if x.Host == d.Host && x.Port == d.Port && x.Protocol == d.Protocol {
					dup = true
				}
			}
			if !dup {
				row.Declared = append(row.Declared, d)
			}
		}
	}
	rows := make([]Row, 0, len(byDomain))
	for _, r := range byDomain {
		rows = append(rows, *r)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Lines[0] < rows[j].Lines[0] })
	return rows, problems, nil
}

// parseDeclared reads host[:port][/protocol].
func parseDeclared(s string, reg normalise.Registrable) (Declared, error) {
	d := Declared{Protocol: "tls", Port: 443}
	explicit := false
	if i := strings.LastIndex(s, "/"); i >= 0 {
		explicit = true
		d.Protocol = strings.ToLower(s[i+1:])
		s = s[:i]
		if !contains([]string{"tls", "ssh", "smtp"}, d.Protocol) {
			return d, errors.New("protocol must be tls, ssh or smtp")
		}
	}
	host := s
	if h, p, ok := strings.Cut(s, ":"); ok && !strings.Contains(p, ":") {
		port, err := strconv.Atoi(p)
		if err != nil || port < 1 || port > 65535 {
			return d, errors.New("bad port")
		}
		host, d.Port = h, port
		if !explicit {
			switch port {
			case 22:
				d.Protocol = "ssh"
			case 25:
				d.Protocol = "smtp"
			}
		}
	} else if d.Protocol == "ssh" {
		d.Port = 22
	} else if d.Protocol == "smtp" {
		d.Port = 25
	}
	if _, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return d, errors.New("an address, not a name: endpoints are named hosts")
	}
	n := normalise.Normalise(host, reg)
	if n.Kind == normalise.Rejected {
		return d, errors.New(n.Reason)
	}
	if n.Name == "" {
		return d, errors.New("not a host name")
	}
	d.Host = n.Name
	d.Role = RoleFor(d.Host, d.Protocol)
	if d.Role == "marketing" || d.Role == "portal" {
		d.Role = "data" // the buyer declared it: its systems send data there
	}
	return d, nil
}

// RoleFor guesses an endpoint's role from its name, for the default role
// weight (5 December plan, "Endpoints and weights"). A buyer may change it.
func RoleFor(host, protocol string) string {
	if protocol == "smtp" {
		return "mail"
	}
	if protocol == "ssh" {
		return "data"
	}
	first := strings.SplitN(host, ".", 2)[0]
	for _, r := range []struct {
		role  string
		names []string
	}{
		{"auth", []string{"login", "sso", "auth", "id", "idp", "accounts", "signin", "oauth", "identity"}},
		{"admin", []string{"admin", "manage", "console", "dashboard"}},
		{"portal", []string{"portal", "my", "app", "customer", "customers", "secure"}},
		{"marketing", []string{"www", "blog", "docs", "help", "support", "status", "news", "careers"}},
		{"data", []string{"api", "sftp", "ftp", "files", "upload", "data", "edi", "gateway", "transfer"}},
	} {
		for _, n := range r.names {
			if first == n || strings.HasPrefix(first, n+"-") || strings.HasPrefix(first, n+"2") {
				return r.role
			}
		}
	}
	if strings.Count(host, ".") <= 1 {
		return "marketing" // the apex: usually the public site
	}
	return "portal"
}

// Omega is the default role weight: 1.0 data plane, 0.6 authentication, 0.3
// portals, administration and mail, 0.1 marketing and documentation.
func Omega(role string) float64 {
	switch role {
	case "data":
		return 1.0
	case "auth":
		return 0.6
	case "portal", "admin", "mail":
		return 0.3
	}
	return 0.1
}

// Attribution is a_e for an attribution class (5 December plan,
// Appendix "Default parameters"); V2 replaces the discovered classes' values.
func Attribution(class string) float64 {
	switch class {
	case "declared":
		return 1.0
	case "own":
		return 0.9
	case "alias":
		return 0.7
	}
	return 0.5
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
