// Command admin is the operators' tool (Stage 1 plan, "Release and
// deployment" and "Operations"). Every change it makes is recorded with who
// made it and why.
//
//	admin migrate                                          apply database migrations (the deploy's one-off task)
//	admin flag list
//	admin flag set NAME VALUE -by WHO -reason WHY          VALUE is JSON: true, false, ["bank.example"]
//	admin review list                                      endpoints waiting for a person
//	admin review resolve -check ID -host H -class B -by WHO -note TEXT
//	admin rerun -check ID [-reclassify] -by WHO -reason WHY  re-render (and re-classify) and re-deliver
//	admin lab-check -email E -lab-domain D [-hosts h1,h2]  a lab check of the matrix (or the hosts), verified at once
//	admin status -check ID
//	admin canary [-wait 45m]                               run the canary now and wait for its verdict (exit 1 on failure)
//	admin keys                                             print a fresh application secret (token and CSRF keys)
//	admin tenant list|create|flag|owner ...                Stage 3's buyer organisations (internal/tools/tenants)
//	admin ratings recompute -rating ID | -since 24h        score stored snapshots again; exit 1 unless every bit matches
//	admin cbom -endpoints H:443,... -version R          our own CBOM, checked by our own verifier
//	admin v3 draw|report ...                               Stage 4's grading reliability (blind double grading)
//	admin v5 [-synthetic]                                  Stage 4's sensitivity of the ordering to the weights
//	admin v7 -snapshot FILE                                Stage 4's gaming pre-run on a snapshot
//	admin v6 hosts|freeze|run|analyse ...                  Stage 4's 15 March test (headless Chrome)
//	admin v6 dated -chrome PATH -expect FILE               Stage 5's weekly check of each dated rule in stable Chrome
//	admin event publish ID -title T -announced T -scope S -source URL -by WHO
//	                                                        add a dated rule to the watch feed; re-score; tell webhooks
//	admin handcheck sheet|compare ...                      the hand-check tool (cmd/handcheck), inside the VPC
//	admin loadtest replay|run ...                          the load-test tool (cmd/loadtest), inside the VPC
//	admin panel candidates|run|collect|build|compare ...   Stage 2's regression panel (internal/tools/panel)
//	admin v1b sample|rerun|compare|radar ...               Stage 2's field-agreement test V1(b) (internal/tools/v1b);
//	                                                       the probe hosts run "prober v1b" as a one-off task
//	admin backtest ...                                     Stage 5's back-test of method 1.1
//	admin method11 notify -in FILE -by WHO                 Stage 5's notices of method 1.1
//	admin residency setup|publish|subscribe|check ...      Stage 5's residency (the migrate step runs check)
//	admin tenant move copy|switch|purge ...                Stage 5's move of a tenant between the stacks; copy takes
//	                                                       -to-host H -to-secret ARN (the other stack's master secret)
//	admin grading review -week D | check -since D -analysts A,B
//	                                                       Stage 5's double grading: a week's review; the sample reproduced
//	admin drill point|compare|rehearse ...                 Stage 5's restore drill (internal/tools/drill)
//	admin controls check | stale -as-of D -evidence FILE   Stage 5's SOC 2 control matrix and its evidence's freshness
//	admin controls period -from D -to D -instances F -events F -holidays F
//	                                                       Stage 6's Type II populations and their holes
//	admin audit check | checkpoint                         Stage 6's audit chains: verify every one; sign the heads now
//	admin platform add|key|revoke-key|disable|list ...     Stage 6's data API: register platforms and their keys
//	admin meter run | reconcile -month YYYY-MM             Stage 6's metering: cut and send now; compare a month with Stripe
package main

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/paymanprime/rating_pqc/classify"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/internal/tools/handcheck"
	"github.com/paymanprime/rating_pqc/internal/tools/loadtest"
	"github.com/paymanprime/rating_pqc/internal/tools/panel"
	"github.com/paymanprime/rating_pqc/internal/tools/tenants"
	"github.com/paymanprime/rating_pqc/internal/tools/v1b"
	"github.com/paymanprime/rating_pqc/internal/tools/validation"
	"github.com/paymanprime/rating_pqc/lab"
	"github.com/paymanprime/rating_pqc/ratings"
	"github.com/paymanprime/rating_pqc/residency"
	"github.com/paymanprime/rating_pqc/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	if err := run(os.Args[1], os.Args[2:]); err != nil {
		fmt.Fprintln(os.Stderr, "admin:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: admin migrate | flag list | flag set NAME VALUE | review list | review resolve | rerun | lab-check | status | keys | tenant ... | ratings recompute ... | event publish ... | cbom ... | backtest ... | method11 notify ... | residency ... | tenant move ... | grading review|check ... | drill point|compare|rehearse ... | controls check|stale|period ... | audit check|checkpoint | platform ... | meter run|reconcile ... | v2 ... | v3 ... | v4 ... | v5 | v6 ... | v7 ...")
	os.Exit(2)
}

func open(ctx context.Context) (*sql.DB, *freecheck.Deps, error) {
	c := awsapi.NewClient(appenv.Get("AWS_REGION"))
	dsn, err := appenv.DSN(ctx, c)
	if err != nil {
		return nil, nil, err
	}
	db, err := store.Open(ctx, dsn)
	if err != nil {
		return nil, nil, err
	}
	d := &freecheck.Deps{DB: db, BaseURL: appenv.Get("PQR_BASE_URL"), Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	if appenv.Get("PQR_APP_SECRET_ID") != "" || appenv.Get("PQR_APP_SECRETS") != "" {
		if s, err := appenv.LoadSecrets(ctx, c); err == nil {
			d.TokenKey = s.TokenKey
		}
	}
	return db, d, nil
}

func run(cmd string, args []string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	switch cmd {
	case "handcheck":
		os.Exit(handcheck.Main(args))
	case "loadtest":
		os.Exit(loadtest.Main(args))
	case "panel":
		os.Exit(panel.Main(args))
	case "v1b":
		os.Exit(v1b.Main(args))
	case "v2":
		os.Exit(validation.MainV2(args))
	case "v4":
		os.Exit(validation.MainV4(args))
	case "v3", "v5", "v7":
		os.Exit(validation.MainV357(cmd, args))
	case "v6":
		os.Exit(validation.MainV6(args))
	case "backtest":
		os.Exit(validation.MainBacktest(args))
	}
	if cmd == "cbom" {
		return cbomCmd(ctx, args)
	}
	if cmd == "keys" {
		k := func() []byte { b := make([]byte, 32); _, _ = rand.Read(b); return b }
		b, _ := json.MarshalIndent(appenv.Secrets{TokenKey: k(), CSRFKey: k(), Turnstile: "SET-ME", CertSpotter: "SET-ME"}, "", "  ")
		fmt.Println(string(b))
		return nil
	}
	if cmd == "drill" {
		return drillCmd(ctx, args)
	}
	if cmd == "controls" {
		return controlsCmd(args)
	}
	db, d, err := open(ctx)
	if err != nil {
		return err
	}
	defer db.Close()
	if cmd == "tenant" {
		a, err := moveArgs(ctx, args)
		if err != nil {
			return err
		}
		return tenants.Run(ctx, db, a, os.Stdout)
	}
	if cmd == "ratings" {
		return ratingsCmd(ctx, db, args)
	}
	if cmd == "event" {
		return eventCmd(ctx, db, args)
	}
	if cmd == "method11" {
		return methodCmd(ctx, db, args)
	}
	if cmd == "residency" {
		return residencyCmd(ctx, db, args)
	}
	if cmd == "grading" {
		return gradingCmd(ctx, db, d.TokenKey, args)
	}
	if cmd == "audit" {
		return auditCmd(ctx, db, &appenv.App{AWS: awsapi.NewClient(appenv.Get("AWS_REGION"))}, args)
	}
	if cmd == "platform" {
		return platformCmd(ctx, db, args)
	}
	if cmd == "meter" {
		return meterCmd(ctx, db, args)
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	by := fs.String("by", "", "who is making the change")
	reason := fs.String("reason", "", "why")
	check := fs.String("check", "", "check ID")
	host := fs.String("host", "", "endpoint host")
	class := fs.String("class", "", "class A to E")
	note := fs.String("note", "", "review note")
	reclassify := fs.Bool("reclassify", false, "classify again from the stored observations")
	email := fs.String("email", "", "where the lab report goes")
	labDomain := fs.String("lab-domain", "", "the lab's domain")
	hosts := fs.String("hosts", "", "comma-separated hosts instead of the lab matrix")
	wait := fs.Duration("wait", 45*time.Minute, "how long the canary may take")
	sub := ""
	if (cmd == "flag" || cmd == "review") && len(args) > 0 {
		sub, args = args[0], args[1:]
	}
	var pos []string
	for len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		pos, args = append(pos, args[0]), args[1:]
	}
	_ = fs.Parse(args)
	switch cmd + " " + sub {
	case "migrate ":
		applied, err := store.Migrate(ctx, db)
		fmt.Println("applied:", strings.Join(applied, ", "))
		if err != nil {
			return err
		}
		// Stage 3: the login roles' passwords, injected from Secrets Manager.
		if err := store.SetRolePasswords(ctx, db, os.Getenv("PQR_DB_APP_PASSWORD"), os.Getenv("PQR_DB_GRADER_PASSWORD")); err != nil {
			return err
		}
		if os.Getenv("PQR_DB_APP_PASSWORD") != "" {
			fmt.Println("pqr_app and pqr_grader passwords set from their secrets")
		}
		// Stage 5: the stack this database is, once (PQR_STACK), and the
		// residency guard after every migration: a violation stops the
		// service's start, so a migration ships only where it is clean.
		if st := os.Getenv("PQR_STACK"); st != "" {
			if cur, err := residency.Stack(ctx, db); err != nil {
				return err
			} else if cur != st {
				var tenants int
				if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pqr.tenant`).Scan(&tenants); err != nil {
					return err
				}
				if tenants > 0 {
					return fmt.Errorf("residency: this database is the %s stack and holds tenants; PQR_STACK says %s", cur, st)
				}
				if err := residency.Setup(ctx, db, st); err != nil {
					return err
				}
			}
		}
		if pw := os.Getenv("PQR_DB_REPLICATION_PASSWORD"); pw != "" {
			if err := residency.Role(ctx, db, pw); err != nil {
				return err
			}
			fmt.Println("pqr_replication set from its secret")
		}
		return residencyCmd(ctx, db, []string{"check"})
	case "flag list":
		rows, err := db.QueryContext(ctx, `SELECT name, value::text, changed_by, changed_at FROM flag ORDER BY name`)
		if err != nil {
			return err
		}
		defer rows.Close()
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		for rows.Next() {
			var n, v, b string
			var at time.Time
			_ = rows.Scan(&n, &v, &b, &at)
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", n, v, b, at.UTC().Format(time.RFC3339))
		}
		return w.Flush()
	case "flag set":
		if len(pos) != 2 {
			return errors.New("flag set NAME VALUE -by WHO -reason WHY")
		}
		var v any
		if err := json.Unmarshal([]byte(pos[1]), &v); err != nil {
			return fmt.Errorf("value must be JSON: %w", err)
		}
		return freecheck.SetFlag(ctx, db, pos[0], v, *by, *reason)
	case "review list":
		rows, err := db.QueryContext(ctx, `SELECT e.check_id, e.host, COALESCE(e.class, ''), COALESCE(e.review_reason, ''), c.created_at
			FROM endpoint e JOIN free_check c ON c.id = e.check_id WHERE e.status = 'review' AND e.reviewed_at IS NULL ORDER BY c.created_at`)
		if err != nil {
			return err
		}
		defer rows.Close()
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		for rows.Next() {
			var id, h, cl, why string
			var at time.Time
			_ = rows.Scan(&id, &h, &cl, &why, &at)
			fmt.Fprintf(w, "%s\t%s\tclassifier said %s\t%s\n", id, h, cl, why)
		}
		return w.Flush()
	case "review resolve":
		if *check == "" || *host == "" || *by == "" || *note == "" || len(*class) != 1 || !strings.Contains("ABCDE", *class) {
			return errors.New("review resolve -check ID -host H -class A..E -by WHO -note TEXT")
		}
		res, err := db.ExecContext(ctx, `UPDATE endpoint SET status = 'measured', class = $3, reviewed_by = $4, reviewed_at = now(),
			review_reason = review_reason || ' Resolved by ' || $4 || ': ' || $5 WHERE check_id = $1 AND host = $2 AND status = 'review'`,
			*check, *host, *class, *by, *note)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n != 1 {
			return errors.New("no endpoint under review with that check and host")
		}
		return d.Rerun(ctx, *check, false)
	case "rerun ":
		if *check == "" || *by == "" || *reason == "" {
			return errors.New("rerun -check ID [-reclassify] -by WHO -reason WHY")
		}
		d.Log.Info("rerun", "check", *check, "by", *by, "reason", *reason, "reclassify", *reclassify)
		return d.Rerun(ctx, *check, *reclassify)
	case "lab-check ":
		if *email == "" || (*labDomain == "" && *hosts == "") {
			return errors.New("lab-check -email E -lab-domain D [-hosts h1,h2]")
		}
		var hs []string
		if *hosts != "" {
			hs = strings.Split(*hosts, ",")
		} else {
			for _, e := range lab.Matrix {
				hs = append(hs, e.Label+"."+*labDomain)
			}
		}
		id, err := d.CreateLabCheck(ctx, *email, hs)
		if err != nil {
			return err
		}
		fmt.Println(id)
		return nil
	case "canary ":
		dom := appenv.Get("PQR_CANARY_LAB_DOMAIN")
		if dom == "" {
			return errors.New("PQR_CANARY_LAB_DOMAIN is not set")
		}
		d.Canary = &freecheck.Canary{Email: appenv.Get("PQR_CANARY_EMAIL"), LabDomain: dom, SiteHost: appenv.Get("PQR_SITE_HOST")}
		wctx, cancel := context.WithTimeout(context.Background(), *wait)
		defer cancel()
		ok, detail, err := d.RunCanary(wctx, 15*time.Second)
		fmt.Println(detail)
		if err != nil {
			return err
		}
		if !ok {
			return errors.New("canary failed")
		}
		fmt.Println("canary passed")
		return nil
	case "status ":
		var state string
		var notes []byte
		if err := db.QueryRowContext(ctx, `SELECT state, notes FROM free_check WHERE id = $1`, *check).Scan(&state, &notes); err != nil {
			return err
		}
		fmt.Printf("%s %s\n", state, notes)
		rows, err := db.QueryContext(ctx, `SELECT host, status, COALESCE(class, ''), COALESCE(e_reason, not_measured_reason, review_reason, '') FROM endpoint WHERE check_id = $1 ORDER BY host`, *check)
		if err != nil {
			return err
		}
		defer rows.Close()
		w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
		for rows.Next() {
			var h, st, cl, why string
			_ = rows.Scan(&h, &st, &cl, &why)
			if exp, ok := lab.Expected(h, *labDomain); ok && *labDomain != "" && st == classify.StatusMeasured {
				why = fmt.Sprintf("%s (lab %s expects %s)", why, exp.ID, exp.Want)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", h, st, cl, why)
		}
		return w.Flush()
	}
	usage()
	return nil
}

// ratingsCmd recomputes stored ratings from their snapshots, under the
// profile and method each names, and compares the bits (F-5). It acts as
// pqr_owner: it reads every tenant's ratings and changes nothing.
func ratingsCmd(ctx context.Context, db *sql.DB, args []string) error {
	if len(args) == 0 || args[0] != "recompute" {
		return errors.New("ratings recompute -rating ID | -since DURATION")
	}
	fs := flag.NewFlagSet("ratings recompute", flag.ExitOnError)
	id := fs.String("rating", "", "one rating's id")
	since := fs.Duration("since", 0, "every rating computed within this long")
	_ = fs.Parse(args[1:])
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE pqr_owner`); err != nil {
		return err
	}
	var ids []string
	switch {
	case *id != "":
		ids = []string{*id}
	case *since > 0:
		rs, err := tx.QueryContext(ctx, `SELECT id::text FROM pqr.rating WHERE computed_at > now() - $1::interval ORDER BY computed_at`,
			fmt.Sprintf("%d seconds", int(since.Seconds())))
		if err != nil {
			return err
		}
		for rs.Next() {
			var x string
			_ = rs.Scan(&x)
			ids = append(ids, x)
		}
		rs.Close()
	default:
		return errors.New("ratings recompute -rating ID | -since DURATION")
	}
	bad := 0
	for _, r := range ids {
		stored, again, err := ratings.Recompute(ctx, tx, r)
		switch {
		case err != nil:
			bad++
			fmt.Printf("%s  error: %v\n", r, err)
		case stored != again:
			bad++
			fmt.Printf("%s  MISMATCH stored %s, now %s\n", r, stored, again)
		}
	}
	fmt.Printf("%d ratings recomputed, %d differ\n", len(ids), bad)
	if bad > 0 {
		return fmt.Errorf("%d ratings did not reproduce", bad)
	}
	return nil
}
