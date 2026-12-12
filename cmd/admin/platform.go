package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/platform"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// platformCmd: "admin platform add | key | revoke-key | disable | list"
// (Stage 6, the data API). A platform is registered by staff once its
// licence is signed; each has at most two live keys, so it can rotate:
// make the new key, let the platform switch, revoke the old.
func platformCmd(ctx context.Context, db *sql.DB, args []string) error {
	usage := errors.New("platform add -name N -customer cus_... [-about TEXT] -by WHO | key -platform ID -by WHO | revoke-key -key ID | disable -platform ID | list")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("platform "+args[0], flag.ContinueOnError)
	name := fs.String("name", "", "the platform's name, as suppliers see it")
	about := fs.String("about", "", "what suppliers read before licensing it")
	customer := fs.String("customer", "", "its Stripe customer (cus_...)")
	plat := fs.String("platform", "", "the platform's ID")
	key := fs.String("key", "", "a key's ID (the 24 hex digits after pqd_)")
	by := fs.String("by", "", "who is doing this")
	if err := fs.Parse(args[1:]); err != nil {
		return usage
	}
	return tenancy.Tx(ctx, db, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		switch args[0] {
		case "add":
			if *name == "" || *by == "" {
				return usage
			}
			var id string
			if err := tx.QueryRowContext(ctx, `SELECT pqr.platform_add($1, $2, $3, $4)`, *name, *about, *customer, *by).Scan(&id); err != nil {
				return err
			}
			fmt.Println("platform", id)
			return tenancy.Audit(ctx, tx, tenancy.Principal{Role: tenancy.Service, Actor: "staff:" + *by}, "platform.add", "platform:"+id, *name)
		case "key":
			if *plat == "" || *by == "" {
				return usage
			}
			k, err := platform.NewKey()
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `SELECT pqr.platform_key_add($1, $2, $3, $4)`, *plat, k.ID, k.Hash[:], *by); err != nil {
				return err
			}
			fmt.Println("Give the platform this key now; it is not shown again:")
			fmt.Println(k.Token)
			return tenancy.Audit(ctx, tx, tenancy.Principal{Role: tenancy.Service, Actor: "staff:" + *by}, "platform.key", "platform:"+*plat, k.ID)
		case "revoke-key":
			var ok bool
			if err := tx.QueryRowContext(ctx, `SELECT pqr.platform_key_revoke($1)`, *key).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return errors.New("no live key " + *key)
			}
			fmt.Println("revoked; it stops at once")
			return nil
		case "disable":
			var ok bool
			if err := tx.QueryRowContext(ctx, `SELECT pqr.platform_disable($1)`, *plat).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return errors.New("no enabled platform " + *plat)
			}
			fmt.Println("disabled: its keys stop and its grants cover nothing")
			return tenancy.Audit(ctx, tx, tenancy.Principal{Role: tenancy.Service, Actor: "staff:" + *by}, "platform.disable", "platform:"+*plat, "")
		case "list":
			rs, err := tx.QueryContext(ctx, `SELECT id::text, name, stripe_customer, disabled, live_keys, grants FROM pqr.platform_list()`)
			if err != nil {
				return err
			}
			defer rs.Close()
			w := tabwriter.NewWriter(os.Stdout, 2, 8, 2, ' ', 0)
			fmt.Fprintln(w, "ID\tNAME\tCUSTOMER\tDISABLED\tKEYS\tGRANTS")
			for rs.Next() {
				var id, n, c string
				var dis bool
				var k, g int
				if err := rs.Scan(&id, &n, &c, &dis, &k, &g); err != nil {
					return err
				}
				fmt.Fprintf(w, "%s\t%s\t%s\t%v\t%d\t%d\n", id, n, c, dis, k, g)
			}
			w.Flush()
			return rs.Err()
		}
		return usage
	})
}

// meterCmd: "admin meter run | reconcile -month 2028-02". run cuts and
// sends now, as the hourly job does; reconcile compares each platform's
// month with Stripe's meter (D-2).
func meterCmd(ctx context.Context, db *sql.DB, args []string) error {
	usage := errors.New("meter run | reconcile -month YYYY-MM")
	if len(args) == 0 {
		return usage
	}
	c := awsapi.NewClient(appenv.Get("AWS_REGION"))
	sec, err := appenv.LoadSecrets(ctx, c)
	if err != nil {
		return err
	}
	j := &platform.Jobs{DB: db, Sink: (&appenv.App{Secrets: sec}).Meter()}
	switch args[0] {
	case "run":
		bs, err := j.Cut(ctx)
		if err != nil {
			return err
		}
		rep, err := j.Send(ctx)
		if err != nil {
			return err
		}
		fmt.Printf("cut %d batches; sent %d, already at the meter %d, empty %d, failed %d\n", len(bs), rep.Sent, rep.Duplicates, rep.Empty, rep.Failed)
		if rep.Failed > 0 {
			return errors.New("some batches were not sent: see the log, and run again")
		}
		return nil
	case "reconcile":
		fs := flag.NewFlagSet("meter reconcile", flag.ContinueOnError)
		month := fs.String("month", "", "the month, YYYY-MM")
		if err := fs.Parse(args[1:]); err != nil {
			return usage
		}
		from, err := time.Parse("2006-01", *month)
		if err != nil {
			return usage
		}
		ls, err := j.Reconcile(ctx, from)
		if err != nil {
			return err
		}
		w := tabwriter.NewWriter(os.Stdout, 2, 8, 2, ' ', 0)
		fmt.Fprintln(w, "PLATFORM\tBATCHES\tUNSENT\tOURS\tSTRIPE\tEQUAL")
		bad := 0
		for _, l := range ls {
			fmt.Fprintf(w, "%s\t%d\t%d\t%d\t%d\t%v\n", l.Name, l.Batches, l.Unsent, l.Ours, l.Meter, l.Equal)
			if !l.Equal {
				bad++
			}
		}
		w.Flush()
		if bad > 0 {
			return fmt.Errorf("%d platforms differ: see docs/runbooks/data-api.md", bad)
		}
		return nil
	}
	return usage
}
