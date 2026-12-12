package ratings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/report"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/store"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// A method change is announced 30 days ahead (Stage 5 plan, "Notice
// procedure", M-3): every buyer gets the list of its suppliers whose band
// would change or whose score moves by more than one point, and each such
// supplier gets its own before-and-after, with the findings that cause it
// and the disputes route. A supplier is written to only through a buyer that
// has itself written to the supplier (a sent campaign): which buyers monitor
// a supplier is confidential, so a supplier no buyer has contacted gets no
// letter that would tell it it is monitored.
const (
	KindMethodNotice = "method_notice" // one buyer's list
	KindMethodLetter = "method_letter" // one supplier's before-and-after, for one buyer
)

// NoticeItem is one supplier on a buyer's list.
type NoticeItem struct {
	Supplier  string          `json:"supplier"`
	Name      string          `json:"name"`
	FromScore float64         `json:"from_score"`
	FromBand  string          `json:"from_band"`
	ToScore   float64         `json:"to_score"`
	ToBand    string          `json:"to_band"`
	Findings  []score.Finding `json:"findings"`
}

// NoticeArgs is a method_notice job; LetterArgs a method_letter job.
type NoticeArgs struct {
	Method string       `json:"method"`
	From   time.Time    `json:"from"` // in force from
	Tenant string       `json:"tenant"`
	Items  []NoticeItem `json:"items"`
}

type LetterArgs struct {
	Method string     `json:"method"`
	From   time.Time  `json:"from"`
	Tenant string     `json:"tenant"`
	Item   NoticeItem `json:"item"`
}

// QueueNotices queues one notice per buyer and one letter per listed
// supplier. Keys name the method, buyer and supplier, so running it twice
// sends nothing twice.
func QueueNotices(ctx context.Context, q store.Querier, method string, from time.Time, byTenant map[string][]NoticeItem) (int, error) {
	n := 0
	tenants := make([]string, 0, len(byTenant))
	for t := range byTenant {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)
	for _, t := range tenants {
		items := byTenant[t]
		ok, err := jobq.Insert(ctx, q, KindMethodNotice, "notice:"+method+":"+t, NoticeArgs{Method: method, From: from, Tenant: t, Items: items}, time.Time{})
		if err != nil {
			return n, err
		}
		if ok {
			n++
		}
		for _, it := range items {
			ok, err := jobq.Insert(ctx, q, KindMethodLetter, "letter:"+method+":"+t+":"+it.Supplier,
				LetterArgs{Method: method, From: from, Tenant: t, Item: it}, time.Time{})
			if err != nil {
				return n, err
			}
			if ok {
				n++
			}
		}
	}
	return n, nil
}

func describe(fs []score.Finding) string {
	if len(fs) == 0 {
		return "  (no single finding: the change comes from how existing observations are weighed)\n"
	}
	var b strings.Builder
	for _, f := range fs {
		fmt.Fprintf(&b, "  - %s %s", f.Code, f.Ref)
		if f.Detail != "" {
			fmt.Fprintf(&b, ": %s", f.Detail)
		}
		b.WriteString("\n")
	}
	return b.String()
}

func (d *Deps) methodNotice(ctx context.Context, _ *sql.Tx, j jobq.Job) error {
	var a NoticeArgs
	if err := json.Unmarshal(j.Args, &a); err != nil || a.Tenant == "" || len(a.Items) == 0 {
		return jobq.Permanent(errors.New("ratings: bad notice arguments"))
	}
	if d.Mail == nil {
		return nil
	}
	var to []string
	err := tenancy.Tx(ctx, d.DB, tenancy.ForTenant(a.Tenant), func(tx *sql.Tx) error {
		var err error
		to, err = queryStrings(ctx, tx, `SELECT email FROM pqr.tenant_recipients()`)
		return err
	})
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "Rating method %s comes into force on %s. Until then your suppliers' pages show their ratings under both methods, labelled.\n\n",
		a.Method, a.From.UTC().Format("2 January 2006"))
	fmt.Fprintf(&b, "Under %s, these %d suppliers' ratings change band or move by more than one point (back-test on the frozen portfolio):\n\n", a.Method, len(a.Items))
	for _, it := range a.Items {
		fmt.Fprintf(&b, "%s: %.1f (band %s) becomes %.1f (band %s)\n%s%s/app/suppliers/%s\n\n", it.Name, it.FromScore, it.FromBand, it.ToScore, it.ToBand,
			describe(it.Findings), d.BaseURL, it.Supplier)
	}
	b.WriteString("The method paper and the back-test are published with the profile files and their hashes. Earlier ratings keep their method version and remain reproducible.\n\nYou receive this because you are an owner or analyst of your organisation's account.\n")
	e := report.Email{Subject: fmt.Sprintf("Rating method %s from %s: %d of your suppliers move", a.Method, a.From.UTC().Format("2 January"), len(a.Items)), Text: b.String()}
	for _, addr := range to {
		if _, err := d.Mail.Send(ctx, addr, e, map[string]string{"kind": "method_notice", "method": a.Method}); err != nil {
			return err
		}
	}
	return nil
}

func (d *Deps) methodLetter(ctx context.Context, _ *sql.Tx, j jobq.Job) error {
	var a LetterArgs
	if err := json.Unmarshal(j.Args, &a); err != nil || a.Tenant == "" || a.Item.Supplier == "" {
		return jobq.Permanent(errors.New("ratings: bad letter arguments"))
	}
	if d.Mail == nil {
		return nil
	}
	var to, from string
	err := tenancy.Tx(ctx, d.DB, tenancy.ForTenant(a.Tenant), func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT contact_email, from_name FROM pqr.campaign WHERE tenant_id = $1 AND supplier_id = $2
			AND sent_at IS NOT NULL AND bounced_at IS NULL ORDER BY sent_at DESC LIMIT 1`, a.Tenant, a.Item.Supplier).Scan(&to, &from)
	})
	if errors.Is(err, sql.ErrNoRows) {
		d.log().Info("method letter not sent: the buyer has not written to the supplier", "tenant", a.Tenant, "supplier", a.Item.Supplier)
		return nil
	}
	if err != nil {
		return err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s rates your organisation's post-quantum readiness with us. Rating method %s comes into force on %s, and changes that rating:\n\n",
		from, a.Method, a.From.UTC().Format("2 January 2006"))
	fmt.Fprintf(&b, "  before: %.1f, band %s\n  after:  %.1f, band %s\n\nWhat causes the change:\n%s\n", a.Item.FromScore, a.Item.FromBand, a.Item.ToScore, a.Item.ToBand,
		describe(a.Item.Findings))
	fmt.Fprintf(&b, "Every finding comes from what our probes observed on your public endpoints. If you think one is wrong, open a dispute: we acknowledge it within two business days and re-measure observations from two regions.\n\n%s/portal/disputes\n\nThe method paper explains each change; earlier ratings keep their method and remain reproducible.\n", d.BaseURL)
	e := report.Email{Subject: fmt.Sprintf("Your rating under method %s, from %s", a.Method, a.From.UTC().Format("2 January")), Text: b.String()}
	_, err = d.Mail.Send(ctx, to, e, map[string]string{"kind": "method_letter", "method": a.Method})
	return err
}
