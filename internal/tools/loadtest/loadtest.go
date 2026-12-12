// Package loadtest is the loadtest command, also run as "admin loadtest".
//
// Command loadtest runs the plan's load test (Stage 1 plan, "Load test",
// acceptance test T-12): our system's capacity apart from the external
// certificate-search quota.
//
//	loadtest replay -listen :8089 -suffix load.lab.example [-recorded DIR]
//	    A certificate-search replay server. Point the workers at it with
//	    PQR_CT_BASE_URL=http://<host>:8089/v1/issuances. Domains under the
//	    suffix get recorded answers (files of issuances from the Stage 0 smoke
//	    run, names rewritten to the synthetic domain) or synthetic ones. The
//	    suffix must resolve, by wildcard, to the lab host.
//
//	loadtest run -checks 10 -domains 50 -within 10m -suffix load.lab.example -email ops@pqr.example [-slowest 60m] [-p95 45m]
//	    Submits the checks evenly over the window as lab checks, waits for
//	    them, and reports per-check times, the 95th percentile, the limiter
//	    peaks and the busiest endpoint's connections. Exits 1 unless all are
//	    delivered within -slowest, the 95th percentile is under -p95, none
//	    failed, no limit was passed, and no endpoint took more than 9
//	    connections in one attempt or 18 in all (Stage 2, U-10; with
//	    probe_set_r01 off, P1 alone keeps well under).
//
//	Stage 2's U-10 is one check of 20 domains of 25 names each behind one
//	address under probe set R0.1 (-probe-set fixes it for these lab checks
//	only; the flag is not touched):
//	    loadtest run -checks 1 -domains 20 -within 1m -slowest 15m -p95 15m -probe-set r0.1 ...
package loadtest

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/pki/ctsearch"
	"github.com/paymanprime/rating_pqc/store"
)

// Main runs the command with its arguments (without the program name) and
// returns the exit code.
func Main(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: loadtest replay|run [flags]")
		return 2
	}
	fs := flag.NewFlagSet(args[0], flag.ExitOnError)
	listen := fs.String("listen", ":8089", "replay listener")
	suffix := fs.String("suffix", "", "synthetic domains are dNN.<suffix>")
	recorded := fs.String("recorded", "", "directory of recorded issuance arrays (JSON)")
	checks := fs.Int("checks", 10, "checks to submit")
	domains := fs.Int("domains", 50, "domains per check")
	within := fs.Duration("within", 10*time.Minute, "window to submit them in")
	email := fs.String("email", "", "where the reports go")
	timeout := fs.Duration("timeout", 75*time.Minute, "how long to wait")
	slowest := fs.Duration("slowest", 60*time.Minute, "every check delivered within this (T-12: 60m; U-10: 15m)")
	p95 := fs.Duration("p95", 45*time.Minute, "95th percentile under this (T-12: 45m)")
	probeSet := fs.String("probe-set", "", "fix the checks' probe set (r0 or r0.1); empty follows probe_set_r01")
	_ = fs.Parse(args[1:])
	var err error
	code := 0
	switch args[0] {
	case "replay":
		err = replay(*listen, *suffix, *recorded)
	case "run":
		code, err = runLoad(*checks, *domains, *within, *suffix, *email, *probeSet, *timeout, *slowest, *p95)
	default:
		err = fmt.Errorf("unknown command %q", args[0])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "loadtest:", err)
		return 3
	}
	return code
}

// ---------------------------------------------------------------- replay

func replay(listen, suffix, dir string) error {
	if suffix == "" {
		return fmt.Errorf("-suffix is required")
	}
	var recorded [][]ctsearch.Issuance
	if dir != "" {
		files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
		sort.Strings(files)
		for _, f := range files {
			b, err := os.ReadFile(f)
			if err != nil {
				return err
			}
			var is []ctsearch.Issuance
			if err := json.Unmarshal(b, &is); err != nil {
				return fmt.Errorf("%s: %w", f, err)
			}
			recorded = append(recorded, is)
		}
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		dom := strings.ToLower(q.Get("domain"))
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasSuffix(dom, "."+suffix) || q.Get("after") != "" {
			_, _ = w.Write([]byte("[]")) // second page: empty
			return
		}
		_ = json.NewEncoder(w).Encode(answer(dom, suffix, q.Get("include_subdomains") == "true", recorded))
	})
	slog.Info("replaying certificate search", "listen", listen, "suffix", suffix, "recorded sets", len(recorded))
	srv := &http.Server{Addr: listen, Handler: h, ReadHeaderTimeout: 5 * time.Second}
	return srv.ListenAndServe()
}

// answer returns issuances for a synthetic domain (dNN.<suffix>) or host.
func answer(name, suffix string, whole bool, recorded [][]ctsearch.Issuance) []ctsearch.Issuance {
	parts := strings.Split(strings.TrimSuffix(name, "."+suffix), ".")
	dom := parts[len(parts)-1] + "." + suffix
	idx := 0
	fmt.Sscanf(strings.TrimPrefix(parts[len(parts)-1], "d"), "%d", &idx)
	now := time.Now()
	var out []ctsearch.Issuance
	if len(recorded) > 0 {
		for i, is := range recorded[idx%len(recorded)] {
			var names []string
			for _, n := range is.DNSNames {
				labels := strings.Split(n, ".")
				names = append(names, fmt.Sprintf("%s.%s", labels[0], dom))
			}
			is.DNSNames, is.ID = names, fmt.Sprintf("%s-%d", dom, i)
			out = append(out, is)
		}
	} else {
		for i := 0; i < 30; i++ {
			out = append(out, ctsearch.Issuance{ID: fmt.Sprintf("%s-%d", dom, i), DNSNames: []string{fmt.Sprintf("h%02d.%s", i, dom)},
				Issuer:    ctsearch.Issuer{PubkeySHA256: fmt.Sprintf("%064x", i%4+1), KeyClass: "ecdsa-p384", FriendlyName: fmt.Sprintf("Replay CA %d", i%4)},
				NotBefore: now.AddDate(0, 0, -i), NotAfter: now.AddDate(0, 3, 0)})
		}
	}
	if !whole {
		var one []ctsearch.Issuance
		for _, is := range out {
			for _, n := range is.DNSNames {
				if n == name {
					one = append(one, is)
				}
			}
		}
		return one
	}
	return out
}

// ---------------------------------------------------------------- run

func runLoad(checks, domains int, within time.Duration, suffix, email, probeSet string, timeout, slowest, p95Limit time.Duration) (int, error) {
	if suffix == "" || email == "" {
		return 0, fmt.Errorf("-suffix and -email are required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), within+timeout)
	defer cancel()
	c := awsapi.NewClient(appenv.Get("AWS_REGION"))
	dsn, err := appenv.DSN(ctx, c)
	if err != nil {
		return 0, err
	}
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return 0, err
	}
	defer db.Close()
	sec, err := appenv.LoadSecrets(ctx, c)
	if err != nil {
		return 0, err
	}
	d := &freecheck.Deps{DB: db, TokenKey: sec.TokenKey}
	var ids []string
	gap := within / time.Duration(max(checks, 1))
	for i := 0; i < checks; i++ {
		var hosts []string
		for j := 0; j < domains; j++ {
			hosts = append(hosts, fmt.Sprintf("d%02d.%s", (i*domains+j)%1000, suffix))
		}
		id, err := d.CreateLabCheckWith(ctx, email, hosts, probeSet)
		if err != nil {
			return 0, err
		}
		ids = append(ids, id)
		fmt.Printf("submitted %s at %s\n", id, time.Now().UTC().Format(time.TimeOnly))
		if i < checks-1 {
			time.Sleep(gap)
		}
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		var open int
		if err := db.QueryRowContext(ctx, `SELECT count(*) FROM free_check WHERE id = ANY($1) AND state NOT IN ('delivered','failed')`, "{"+strings.Join(ids, ",")+"}").Scan(&open); err != nil {
			return 0, err
		}
		if open == 0 {
			break
		}
		time.Sleep(15 * time.Second)
	}
	var mins []float64
	failed := 0
	for _, id := range ids {
		var state string
		var verified, delivered *time.Time
		if err := db.QueryRowContext(ctx, `SELECT state, verified_at, delivered_at FROM free_check WHERE id = $1`, id).Scan(&state, &verified, &delivered); err != nil {
			return 0, err
		}
		if state != freecheck.StateDelivered || verified == nil || delivered == nil {
			failed++
			fmt.Printf("%s %s\n", id, state)
			continue
		}
		m := delivered.Sub(*verified).Minutes()
		mins = append(mins, m)
		fmt.Printf("%s delivered in %.1f minutes\n", id, m)
	}
	sort.Float64s(mins)
	p95 := 0.0
	if len(mins) > 0 {
		p95 = mins[int(math.Ceil(0.95*float64(len(mins))))-1]
	}
	var vhost, addr, cdn int
	err = db.QueryRowContext(ctx, `SELECT COALESCE(max((result_meta->'peaks'->>'vhost')::int), 0), COALESCE(max((result_meta->'peaks'->>'addr')::int), 0),
		COALESCE(max((result_meta->'peaks'->>'cdn_addr')::int), 0) FROM probe_group WHERE check_id = ANY($1)`, "{"+strings.Join(ids, ",")+"}").Scan(&vhost, &addr, &cdn)
	if err != nil {
		return 0, err
	}
	worst := 0.0
	if len(mins) > 0 {
		worst = mins[len(mins)-1]
	}
	conns, err := freecheck.CountConnections(ctx, db, ids)
	if err != nil {
		return 0, err
	}
	fmt.Printf("delivered %d of %d; slowest %.1f min; 95th percentile %.1f min; limiter peaks per second: virtual host %d (limit 1), address %d (10), CDN address %d (50)\n",
		len(mins), checks, worst, p95, vhost, addr, cdn)
	fmt.Printf("connections to the busiest of %d endpoints: %d in one attempt (limit %d), %d in all (%d)\n",
		conns.Endpoints, conns.MaxAttempt, freecheck.MaxConnectionsPerAttempt, conns.MaxInAll, freecheck.MaxConnectionsInAll)
	if failed > 0 || worst > slowest.Minutes() || p95 >= p95Limit.Minutes() || vhost > 1 || addr > 10 || cdn > 50 || !conns.Within() {
		fmt.Println("FAIL")
		return 1, nil
	}
	fmt.Println("PASS")
	return 0, nil
}
