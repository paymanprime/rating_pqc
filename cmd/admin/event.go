package main

import (
	"context"
	"database/sql"
	"errors"
	"flag"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/ratings"
)

var eventID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// eventCmd adds an event to the watch feed (a dated rule that scoring
// applies) and, in the same transaction, queues the worker's job that
// re-scores every tenant's suppliers and sends event.published to the
// buyers' webhooks.
//
//	admin event publish ID -title T -announced RFC3339 [-enforced RFC3339] -scope a,b -source URL -by WHO
func eventCmd(ctx context.Context, db *sql.DB, args []string) error {
	if len(args) < 2 || args[0] != "publish" {
		return errors.New("event publish ID -title T -announced RFC3339 [-enforced RFC3339] -scope a,b -source URL -by WHO")
	}
	id := args[1]
	fs := flag.NewFlagSet("event publish", flag.ExitOnError)
	title := fs.String("title", "", "what was announced")
	announced := fs.String("announced", "", "when, RFC 3339")
	enforced := fs.String("enforced", "", "when it takes effect, RFC 3339")
	scope := fs.String("scope", "", "comma-separated scope keys, e.g. ca-key:ecdsa-p256")
	source := fs.String("source", "", "the announcement's URL")
	by := fs.String("by", "", "who is publishing")
	_ = fs.Parse(args[2:])
	if !eventID.MatchString(id) || *title == "" || *by == "" || !strings.HasPrefix(*source, "https://") || *scope == "" {
		return errors.New("event publish needs an id (a-z, 0-9, -), -title, -announced, -scope, an https -source and -by")
	}
	ev := ratings.PublishedEvent{ID: id, Title: *title, Source: *source}
	for _, s := range strings.Split(*scope, ",") {
		if s = strings.TrimSpace(s); s != "" {
			ev.Scope = append(ev.Scope, s)
		}
	}
	var err error
	if ev.Announced, err = time.Parse(time.RFC3339, *announced); err != nil {
		return fmt.Errorf("-announced: %w", err)
	}
	if *enforced != "" {
		t, err := time.Parse(time.RFC3339, *enforced)
		if err != nil {
			return fmt.Errorf("-enforced: %w", err)
		}
		ev.Enforced = &t
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if _, err := tx.ExecContext(ctx, `SET LOCAL ROLE pqr_owner`); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO pqr.event (id, title, announced, enforced, scope, source) VALUES ($1, $2, $3, $4, $5, $6)`,
		ev.ID, ev.Title, ev.Announced, ev.Enforced, "{"+strings.Join(ev.Scope, ",")+"}", ev.Source); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `RESET ROLE`); err != nil {
		return err
	}
	// The worker, as the service, tells the webhooks and re-scores.
	if _, err := jobq.Insert(ctx, tx, ratings.KindEventPublished, id, ratings.EventArgs{Event: id}, time.Time{}); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	fmt.Printf("published %s; every rating will be recomputed, and buyers' webhooks told\n", id)
	return nil
}
