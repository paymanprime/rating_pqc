package ratings

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// BandChange is one buyer's band before and after a grade (web/app's type,
// repeated here so the packages stay apart).
type BandChange struct{ From, To string }

// Impact reports, for a grade the signer is about to record, every buyer
// whose band it would move: each tenant to which the supplier released the
// answer is rated as things stand and again with the grade applied. Buyers
// are not named to the signer.
func (d *Deps) Impact(ctx context.Context, queueID string, rubric float64, grade int) ([]BandChange, error) {
	var supplier string
	var tenants []string
	err := tenancy.Tx(ctx, d.DB, tenancy.ServicePrincipal, func(tx *sql.Tx) error {
		var err error
		tenants, err = queryStrings(ctx, tx, `SELECT tenant_id::text FROM pqr.supplier_tenants(
			(SELECT supplier_id FROM pqr.grade_queue_supplier($1)))`, queueID)
		if err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT supplier_id::text FROM pqr.grade_queue_supplier($1)`, queueID).Scan(&supplier)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	asOf := d.now().Truncate(time.Microsecond)
	var out []BandChange
	for _, t := range tenants {
		err := tenancy.Tx(ctx, d.DB, tenancy.ForTenant(t), func(tx *sql.Tx) error {
			var answer string
			// Visible only if the supplier released its answers to this buyer.
			err := tx.QueryRowContext(ctx, `SELECT answer_id::text FROM pqr.grade_queue WHERE id = $1`, queueID).Scan(&answer)
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			if err != nil {
				return err
			}
			in, err := Build(ctx, tx, d.bank(), t, supplier, asOf)
			if err != nil {
				return err
			}
			m, _, err := d.methodFor(ctx, tx, t, asOf)
			if err != nil {
				return err
			}
			before, err := score.Score(in.Snapshot, in.Profile, m)
			if err != nil {
				return err
			}
			item := in.ItemByAnswer[answer]
			for i := range in.Snapshot.Items {
				it := &in.Snapshot.Items[i]
				if it.ID == item && it.Applies {
					it.Answered, it.Rubric, it.Grade = true, rubric, score.Grade(grade)
				}
			}
			after, err := score.Score(in.Snapshot, in.Profile, m)
			if err != nil {
				return err
			}
			if before.Band != after.Band {
				out = append(out, BandChange{From: before.Band, To: after.Band})
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}
