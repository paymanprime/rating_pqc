package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"os"

	"github.com/paymanprime/rating_pqc/residency"
)

// residencyCmd: "admin residency setup -stack eu | publish | subscribe -name
// from_us -peer CONNINFO [-copy] | check" (Stage 5 plan, "Replication").
// setup once per stack before any tenant is created there; publish and
// subscribe once each side; check before every migration ships, in both
// regions, and in CI.
func residencyCmd(ctx context.Context, db *sql.DB, args []string) error {
	usage := errors.New("residency setup -stack us|eu | publish | subscribe -name NAME -peer CONNINFO [-copy] | check")
	if len(args) == 0 {
		return usage
	}
	fs := flag.NewFlagSet("residency "+args[0], flag.ContinueOnError)
	stack := fs.String("stack", "", "this database's stack")
	name := fs.String("name", "", "the subscription's name, such as from_us")
	peer := fs.String("peer", os.Getenv("PQR_REPLICATION_PEER"), "the other stack's database, as the replication role (key=value form)")
	cp := fs.Bool("copy", false, "copy the peer's existing shared rows first")
	if err := fs.Parse(args[1:]); err != nil {
		return usage
	}
	switch args[0] {
	case "setup":
		return residency.Setup(ctx, db, *stack)
	case "publish":
		return residency.Publish(ctx, db)
	case "subscribe":
		if *name == "" || *peer == "" {
			return usage
		}
		return residency.Subscribe(ctx, db, *name, *peer, *cp)
	case "check":
		s, err := residency.Stack(ctx, db)
		if err != nil {
			return err
		}
		v, err := residency.Violations(ctx, db)
		if err != nil {
			return err
		}
		for _, x := range v {
			fmt.Println("VIOLATION", x)
		}
		if len(v) > 0 {
			return fmt.Errorf("residency: %d violations in the %s stack", len(v), s)
		}
		fmt.Printf("residency: the %s stack has no violations\n", s)
		return nil
	}
	return usage
}
