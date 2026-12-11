// Command ctsmoke measures the certificate-search API on a list of registrable
// domains (acceptance test A-16): pages per domain, latency, timeouts and the
// issuing CAs' key types. The result sets the mean page count used for sizing
// and the per-domain page cap in Stage 1.
//
//	ctsmoke -domains targets.txt -plan medium [-pages 10] > ctsmoke.json
//
// The key comes from CERTSPOTTER_API_KEY or, in the application account, the
// secret named by CERTSPOTTER_SECRET_ID (readable only by the discovery role).
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/pki/ctsearch"
	"github.com/paymanprime/rating_pqc/pki/psl"
)

type row struct {
	Domain    string  `json:"domain"`
	Pages     int     `json:"pages"`
	Issuances int     `json:"issuances"`
	Seconds   float64 `json:"seconds"`
	Truncated bool    `json:"truncated"`
	FellBack  bool    `json:"fell_back"`
	Error     string  `json:"error,omitempty"`
}

func main() {
	domains := flag.String("domains", "", "file with one registrable domain per line")
	plan := flag.String("plan", "medium", "small, medium or large")
	pages := flag.Int("pages", 10, "page cap per domain")
	flag.Parse()
	if err := run(*domains, *plan, *pages); err != nil {
		fmt.Fprintln(os.Stderr, "ctsmoke:", err)
		os.Exit(1)
	}
}

func run(path, plan string, pages int) error {
	ctx := context.Background()
	key := os.Getenv("CERTSPOTTER_API_KEY")
	if key == "" && os.Getenv("CERTSPOTTER_SECRET_ID") != "" {
		var err error
		if key, err = awsapi.NewClient("").GetSecretString(ctx, os.Getenv("CERTSPOTTER_SECRET_ID")); err != nil {
			return err
		}
	}
	if key == "" {
		return errors.New("no API key: set CERTSPOTTER_API_KEY or CERTSPOTTER_SECRET_ID")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var list []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		d := strings.TrimSpace(sc.Text())
		if d == "" || strings.HasPrefix(d, "#") {
			continue
		}
		reg, err := psl.EffectiveTLDPlusOne(d)
		if err != nil {
			return fmt.Errorf("%s: %w", d, err)
		}
		list = append(list, reg)
	}
	c, err := ctsearch.New(key, plan)
	if err != nil {
		return err
	}
	c.MaxPages = pages
	var rows []row
	issuerKeys := map[string]int{}
	totalPages, ok, timeouts := 0, 0, 0
	for _, d := range list {
		start := time.Now()
		r, err := c.Domain(ctx, d, nil)
		x := row{Domain: d, Pages: r.Pages, Issuances: len(r.Issuances), Seconds: time.Since(start).Seconds(), Truncated: r.Truncated, FellBack: r.FellBack}
		if err != nil {
			x.Error = err.Error()
		} else {
			ok++
			totalPages += r.Pages
		}
		if r.FellBack || ctsearch.IsTimeout(err) {
			timeouts++
		}
		for _, is := range r.Issuances {
			issuerKeys[is.Issuer.KeyClass]++
		}
		rows = append(rows, x)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Pages > rows[j].Pages })
	mean := 0.0
	if ok > 0 {
		mean = float64(totalPages) / float64(ok)
	}
	out := map[string]any{"plan": plan, "page_cap": pages, "domains": len(list), "succeeded": ok, "timeouts": timeouts,
		"mean_pages": mean, "issuer_key_classes": issuerKeys, "rows": rows, "measured_at": time.Now().UTC()}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
