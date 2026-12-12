package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/paymanprime/rating_pqc/internal/appenv"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/internal/tools/drill"
	"github.com/paymanprime/rating_pqc/internal/tools/files"
	"github.com/paymanprime/rating_pqc/residency"
	"github.com/paymanprime/rating_pqc/store"
)

// drillCmd is the restore drill (Stage 5, SOC-27; docs/runbooks/restore-drill.md):
//
//	admin drill point -out FILE [-name N] [-force]   record every table's count and checksum now, the services stopped
//	admin drill compare -point FILE -host H [-secret ARN]
//	                                                 the restored instance against the point, then the
//	                                                 application's checks on it (exit 1 on any difference)
//	admin drill rehearse -pgbin DIR -dir DIR [-rows N]
//	                                                 the drill on a local PostgreSQL
//
// FILE is as for the other admin tools (internal/tools/files): in a one-off
// task, s3:results-shadow/admin/drill/NAME.json keeps the point in the
// results bucket for the compare.
func drillCmd(ctx context.Context, args []string) error {
	usage := errors.New("drill point -out FILE | compare -point FILE -host H [-secret ARN] | rehearse -pgbin DIR -dir DIR [-rows N]")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("drill "+args[0], flag.ContinueOnError)
	out := fs.String("out", "", "where the point is written")
	name := fs.String("name", "drill", "the point's name")
	force := fs.Bool("force", false, "record even with other sessions connected (the point is then not exact)")
	pointFile := fs.String("point", "", "the recorded point")
	host := fs.String("host", "", "the restored instance's address")
	secret := fs.String("secret", "", "the restored instance's master secret (Secrets Manager), if not the source's")
	pgbin := fs.String("pgbin", "/usr/lib/postgresql/16/bin", "PostgreSQL's binaries")
	dir := fs.String("dir", "", "the rehearsal's working directory")
	rows := fs.Int("rows", 1000000, "synthetic observations")
	if err := fs.Parse(args[1:]); err != nil {
		return usage
	}
	switch args[0] {
	case "point":
		if *out == "" {
			return usage
		}
		db, _, err := open(ctx)
		if err != nil {
			return err
		}
		defer db.Close()
		conn, err := db.Conn(ctx)
		if err != nil {
			return err
		}
		defer conn.Close()
		if err := drill.Quiet(ctx, conn); err != nil && !*force {
			return err
		}
		p, err := drill.Checksums(ctx, db, *name)
		if err != nil {
			return err
		}
		b, err := json.MarshalIndent(p, "", "  ")
		if err != nil {
			return err
		}
		if err := files.Default.Write(ctx, *out, "application/json", append(b, '\n')); err != nil {
			return err
		}
		fmt.Printf("point %q at %s: %d tables recorded in %s; restore to this time\n", p.Name, p.At.UTC().Format("2006-01-02T15:04:05.000000Z"), len(p.Tables), *out)
		return nil
	case "compare":
		if *pointFile == "" || *host == "" {
			return usage
		}
		b, err := files.Default.Read(ctx, *pointFile)
		if err != nil {
			return err
		}
		want, err := drill.Load(b)
		if err != nil {
			return err
		}
		os.Setenv("PQR_DB_HOST", *host)
		if *secret != "" {
			os.Unsetenv("PQR_DB_PASSWORD")
			os.Setenv("PQR_DB_SECRET_ID", *secret)
		}
		dsn, err := appenv.DSN(ctx, awsapi.NewClient(appenv.Get("AWS_REGION")))
		if err != nil {
			return err
		}
		db, err := store.Open(ctx, dsn)
		if err != nil {
			return err
		}
		defer db.Close()
		got, err := drill.Checksums(ctx, db, "restored")
		if err != nil {
			return err
		}
		d := drill.Compare(want, got)
		for _, x := range d {
			fmt.Println("DIFFERS", x)
		}
		if len(d) > 0 {
			return fmt.Errorf("drill: %d tables differ from the point", len(d))
		}
		fmt.Printf("drill: all %d tables match the point %q of %s\n", len(want.Tables), want.Name, want.At.UTC().Format("2006-01-02T15:04:05Z"))
		// Step 5: the application's own checks on the restored instance.
		ms, err := store.Migrations()
		if err != nil {
			return err
		}
		bad, err := drill.Smoke(ctx, db, ms, func(ctx context.Context) ([]string, error) {
			v, err := residency.Violations(ctx, db)
			var out []string
			for _, x := range v {
				out = append(out, x.String())
			}
			return out, err
		})
		if err != nil {
			return err
		}
		for _, x := range bad {
			fmt.Println("SMOKE", x)
		}
		if len(bad) > 0 {
			return fmt.Errorf("drill: %d of the application's checks failed on the restored instance", len(bad))
		}
		fmt.Println("drill: the application's checks pass on the restored instance")
		return nil
	case "rehearse":
		if *dir == "" {
			return usage
		}
		r, err := drill.Rehearse(ctx, *pgbin, *dir, *rows)
		if err != nil {
			return err
		}
		fmt.Printf("%d observations, %.0f MiB; base backup %v; untar %v; WAL replay and promotion %v\n", r.Rows, r.SizeMiB, r.Backup, r.Untar, r.Replay)
		for _, x := range r.Differences {
			fmt.Println("DIFFERS", x)
		}
		fmt.Printf("late row absent: %v; dropped table back: %v\n", r.LateRowAbsent, r.DroppedBack)
		if !r.Passed() {
			return errors.New("drill: the rehearsal failed")
		}
		fmt.Println("drill passed")
		return nil
	}
	return usage
}
