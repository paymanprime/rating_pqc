// Package responder serves our scanner identity from every probe host: the RFC
// 9511 probe description file, the scanner page, the published address lists,
// and the opt-out form. It reads nothing from a request except the form fields,
// writes nothing to disk, and holds no credential except the right to put a
// message on the opt-out queue.
package responder

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"time"
)

// Address is one published probe source address.
type Address struct {
	Name   string `json:"name"`   // forward-confirmed reverse-DNS name
	IP     string `json:"ip"`     // IPv4 Elastic IP
	Region string `json:"region"` // AWS region
	InUse  bool   `json:"in_use"` // attached to a host now (the rest are reserved for R1)
}

// Config is the responder's configuration. The identity fields come from
// deploy/scanner/scanner.json; the addresses, queue and certificate location
// are added by the probe stack when it builds the task definition.
type Config struct {
	Organisation       string    `json:"organisation"`        // e.g. pqr.example
	ScannerZone        string    `json:"scanner_zone"`        // e.g. scan.pqr.example
	Description        string    `json:"description"`         // the one-line RFC 9511 Description
	Contacts           []string  `json:"contacts"`            // mailto: and https: URIs, group addresses only
	Expires            time.Time `json:"expires"`             // RFC 9116 Expires
	PreferredLanguages string    `json:"preferred_languages"` // e.g. "en"
	MethodURL          string    `json:"method_url"`
	RatePerTarget      string    `json:"rate_per_target"` // shown on the scanner page
	Addresses          []Address `json:"addresses"`
	OptOutQueueURL     string    `json:"optout_queue_url"`
	Cert               struct {
		Bucket   string `json:"bucket"`
		ChainKey string `json:"chain_key"`
		KeyKey   string `json:"key_key"`
		Dir      string `json:"dir"` // local files instead of S3 (development)
	} `json:"cert"`
	ListenHTTPS string `json:"listen_https"`
	ListenHTTP  string `json:"listen_http"`
}

// LoadConfig reads a config from a file path, or from the JSON itself when the
// value starts with "{" (the task definition passes it in an environment
// variable).
func LoadConfig(pathOrJSON string) (*Config, error) {
	b := []byte(pathOrJSON)
	if !strings.HasPrefix(strings.TrimSpace(pathOrJSON), "{") {
		var err error
		if b, err = os.ReadFile(pathOrJSON); err != nil {
			return nil, err
		}
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("responder config: %w", err)
	}
	if c.ListenHTTPS == "" {
		c.ListenHTTPS = ":443"
	}
	if c.ListenHTTP == "" {
		c.ListenHTTP = ":80"
	}
	return &c, c.Validate(time.Now())
}

// MinExpiry is how far ahead Expires must be; CI fails earlier, at 90 days.
const MinExpiry = 30 * 24 * time.Hour

// Validate checks the configuration a scanner identity cannot do without.
func (c *Config) Validate(now time.Time) error {
	var errs []error
	if c.ScannerZone == "" || c.Organisation == "" {
		errs = append(errs, errors.New("organisation and scanner_zone are required"))
	}
	if c.Description == "" || strings.ContainsAny(c.Description, "\r\n") {
		errs = append(errs, errors.New("description must be one line"))
	}
	if len(c.Contacts) == 0 {
		errs = append(errs, errors.New("at least one contact is required"))
	}
	for _, ct := range c.Contacts {
		if !strings.HasPrefix(ct, "mailto:") && !strings.HasPrefix(ct, "https://") {
			errs = append(errs, fmt.Errorf("contact %q must be a mailto: or https: URI", ct))
		}
	}
	if c.Expires.Sub(now) < MinExpiry {
		errs = append(errs, fmt.Errorf("expires %s is less than 30 days away", c.Expires.Format(time.RFC3339)))
	}
	seen := map[string]bool{}
	for _, a := range c.Addresses {
		ip, err := netip.ParseAddr(a.IP)
		if err != nil || !ip.Is4() {
			errs = append(errs, fmt.Errorf("address %q is not IPv4", a.IP))
		}
		if !strings.HasSuffix(a.Name, "."+c.ScannerZone) {
			errs = append(errs, fmt.Errorf("address name %q is not under %s", a.Name, c.ScannerZone))
		}
		if seen[a.Name] || seen[a.IP] {
			errs = append(errs, fmt.Errorf("duplicate address %s %s", a.Name, a.IP))
		}
		seen[a.Name], seen[a.IP] = true, true
	}
	return errors.Join(errs...)
}

// Names returns every name the responder answers for: the scanner zone and each
// probe name.
func (c *Config) Names() []string {
	out := []string{c.ScannerZone}
	for _, a := range c.Addresses {
		out = append(out, a.Name)
	}
	return out
}

func (c *Config) knownHost(h string) (string, bool) {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if i := strings.LastIndexByte(h, ':'); i >= 0 && !strings.Contains(h[i:], "]") {
		h = h[:i]
	}
	for _, n := range c.Names() {
		if h == n {
			return n, true
		}
	}
	return "", false
}
