package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"time"

	"github.com/paymanprime/rating_pqc/internal/tools/files"
	"github.com/paymanprime/rating_pqc/internal/tools/validation"
	"github.com/paymanprime/rating_pqc/ratings"
)

// methodCmd: "admin method11 notify -in notices.json -by WHO" queues the
// buyers' notices and the suppliers' letters from the back-test's notice
// list (Stage 5 plan, "Notice procedure", 1 June). The dates in force come
// from the global flags (admin flag set method11_notice / method11_from).
func methodCmd(ctx context.Context, db *sql.DB, args []string) error {
	if len(args) == 0 || args[0] != "notify" {
		return errors.New("method11 notify -in FILE -by WHO")
	}
	fs := flag.NewFlagSet("method11 notify", flag.ContinueOnError)
	in := fs.String("in", "", "the notice list from admin backtest -notices")
	by := fs.String("by", "", "who sends it")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *in == "" || *by == "" {
		return errors.New("method11 notify -in FILE -by WHO")
	}
	sch, err := ratings.ReadSchedule(ctx, db)
	if err != nil {
		return err
	}
	if sch.From.IsZero() || sch.Notice.IsZero() {
		return errors.New("set method11_notice and method11_from first (admin flag set)")
	}
	if d := sch.From.Sub(time.Now()); d < 30*24*time.Hour-time.Hour {
		return fmt.Errorf("method 1.1 comes into force in %v: the notice must be at least 30 days ahead", d.Round(time.Hour))
	}
	var notices []validation.Notice
	if err := files.Default.ReadJSON(ctx, *in, &notices); err != nil {
		return err
	}
	byTenant := map[string][]ratings.NoticeItem{}
	for _, n := range notices {
		byTenant[n.Tenant] = append(byTenant[n.Tenant], ratings.NoticeItem{Supplier: n.Supplier, Name: n.Name, FromScore: n.From, FromBand: n.FromBand,
			ToScore: n.ToScore, ToBand: n.ToBand, Findings: n.Findings})
	}
	queued, err := ratings.QueueNotices(ctx, db, "1.1.0", sch.From, byTenant)
	if err != nil {
		return err
	}
	fmt.Printf("method11 notify: %d buyers, %d notices and letters queued (by %s)\n", len(byTenant), queued, *by)
	return nil
}
