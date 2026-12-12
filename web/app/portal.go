package app

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/agent"
	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/freecheck"
	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/tenancy"
	"github.com/paymanprime/rating_pqc/verify/e3"
)

// The supplier portal (Stage 3 plan, "Campaigns and release grants"). A
// supplier contact answers once for every buyer that asks, and chooses which
// buyers see the answers and, upload by upload, the artefacts. Everything
// here runs as the supplier: the database shows it only its own rows and the
// campaigns sent to it.
func (s *Server) portalRoutes() []Route {
	return []Route{
		{"GET", "/portal/{$}", SupplierWho, "", s.portalHome},
		{"GET", "/portal/questions/{qid}", SupplierWho, "", s.portalQuestion},
		{"POST", "/portal/questions/{qid}", SupplierWho, "", s.portalAnswer},
		{"GET", "/portal/uploads", SupplierWho, "", s.portalUploads},
		{"POST", "/portal/uploads", SupplierWho, "", s.portalUploadNew},
		{"GET", "/portal/uploads/{id}/done", SupplierWho, "", s.portalUploadDone},
		{"GET", "/portal/uploads/{id}/pages/{n}", SupplierWho, "", s.portalPage},
		{"GET", "/portal/submit", SupplierWho, "", s.portalReview},
		{"POST", "/portal/submit", SupplierWho, "", s.portalSubmit},
		{"GET", "/portal/grants", SupplierWho, "", s.portalGrants},
		{"POST", "/portal/grants/{id}/revoke", SupplierWho, "", s.portalRevoke},
		{"GET", "/portal/ratings", SupplierWho, "", s.portalRatings},
	}
}

type portalCampaign struct {
	ID, From, Tenant string
	Sent, Due        time.Time
	Submitted        sql.NullTime
	Items            int
}

type portalItem struct {
	evidence.Question
	Status    string // "", draft, submitted
	Grade     int
	Asked     []string // which buyers asked it
	Contested bool
}

type portalHome struct {
	Campaigns []portalCampaign
	Items     []portalItem
	Drafts    int
}

// buyersOf returns the buyers (tenant id to name) that sent this supplier a
// campaign: the only buyers it knows of.
func buyersOf(tx *sql.Tx, supplier string) (map[string]string, error) {
	rs, err := tx.Query(`SELECT DISTINCT ON (tenant_id) tenant_id::text, from_name FROM pqr.campaign WHERE supplier_id = $1 AND sent_at IS NOT NULL
		ORDER BY tenant_id, sent_at DESC`, supplier)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]string{}
	for rs.Next() {
		var t, n string
		if err := rs.Scan(&t, &n); err != nil {
			return nil, err
		}
		out[t] = n
	}
	return out, rs.Err()
}

func (s *Server) loadPortal(tx *sql.Tx, supplier string) (portalHome, error) {
	var h portalHome
	rs, err := tx.Query(`SELECT c.id::text, c.from_name, c.tenant_id::text, c.sent_at, c.due_at, c.submitted_at,
		(SELECT count(*) FROM pqr.campaign_item i WHERE i.campaign_id = c.id)
		FROM pqr.campaign c WHERE c.supplier_id = $1 AND c.sent_at IS NOT NULL AND c.cancelled_at IS NULL ORDER BY c.sent_at DESC`, supplier)
	if err != nil {
		return h, err
	}
	for rs.Next() {
		var pc portalCampaign
		if err := rs.Scan(&pc.ID, &pc.From, &pc.Tenant, &pc.Sent, &pc.Due, &pc.Submitted, &pc.Items); err != nil {
			rs.Close()
			return h, err
		}
		h.Campaigns = append(h.Campaigns, pc)
	}
	rs.Close()
	asked := map[string][]string{}
	rs, err = tx.Query(`SELECT i.question_id, c.from_name FROM pqr.campaign_item i JOIN pqr.campaign c ON c.id = i.campaign_id
		WHERE i.supplier_id = $1 AND c.sent_at IS NOT NULL AND c.cancelled_at IS NULL`, supplier)
	if err != nil {
		return h, err
	}
	for rs.Next() {
		var q, from string
		if err := rs.Scan(&q, &from); err != nil {
			rs.Close()
			return h, err
		}
		if !contains(asked[q], from) {
			asked[q] = append(asked[q], from)
		}
	}
	rs.Close()
	status := map[string]string{}
	grade := map[string]int{}
	contested := map[string]bool{}
	rs, err = tx.Query(`SELECT a.question_id, a.status, coalesce((SELECT grade FROM pqr.grade_queue q WHERE q.answer_id = a.id AND q.state = 'graded'
		ORDER BY graded_at DESC LIMIT 1), -1),
		EXISTS (SELECT 1 FROM pqr.contradiction x WHERE x.answer_id = a.id AND x.resolved_at IS NULL)
		FROM pqr.answer a WHERE a.supplier_id = $1`, supplier)
	if err != nil {
		return h, err
	}
	defer rs.Close()
	for rs.Next() {
		var q, st string
		var g int
		var x bool
		if err := rs.Scan(&q, &st, &g, &x); err != nil {
			return h, err
		}
		status[q], grade[q], contested[q] = st, g, x
		if st == "draft" {
			h.Drafts++
		}
	}
	for _, q := range s.Bank.Items {
		if len(asked[q.ID]) == 0 {
			continue
		}
		g, ok := grade[q.ID]
		if !ok {
			g = -1
		}
		sort.Strings(asked[q.ID])
		h.Items = append(h.Items, portalItem{Question: q, Status: status[q.ID], Grade: g, Asked: asked[q.ID], Contested: contested[q.ID]})
	}
	return h, rs.Err()
}

func (s *Server) portalHome(c *Call) error {
	var h portalHome
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		h, err = s.loadPortal(tx, c.P.Supplier)
		return err
	})
	if err != nil {
		return err
	}
	return c.render("portal_home", "Evidence requests", h)
}

type questionPage struct {
	Q          evidence.Question
	Body       string
	NA         bool
	NAReason   string
	NoAction   bool
	Dated      string
	PlannedFor string
	SignedBy   string
	Artefact   string
	Status     string
	Prefill    []endpointRow
	Confirmed  sql.NullBool
	Artefacts  []artefactRow
	AskedBy    []string
	Verifier   string // the verifier that checks this question's evidence (Stage 4), if any
}

// asked reports whether a campaign sent to the supplier asks the question.
func asked(tx *sql.Tx, supplier, qid string) (bool, error) {
	var n int
	err := tx.QueryRow(`SELECT count(*) FROM pqr.campaign_item i JOIN pqr.campaign c ON c.id = i.campaign_id
		WHERE i.supplier_id = $1 AND i.question_id = $2 AND c.sent_at IS NOT NULL AND c.cancelled_at IS NULL`, supplier, qid).Scan(&n)
	return n > 0, err
}

func (s *Server) portalQuestion(c *Call) error {
	q, ok := s.Bank.Get(c.R.PathValue("qid"))
	if !ok {
		return ErrNotFound
	}
	p := questionPage{Q: *q, Verifier: e3.Verifiers[q.ID]}
	err := c.Tx(func(tx *sql.Tx) error {
		ok, err := asked(tx, c.P.Supplier, q.ID)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		var dated, planned sql.NullTime
		var art sql.NullString
		err = tx.QueryRow(`SELECT body, not_applicable, na_reason, no_action, dated_at, planned_for, signed_by, artefact_id::text, status, prefill_confirmed
			FROM pqr.answer WHERE supplier_id = $1 AND question_id = $2`, c.P.Supplier, q.ID).
			Scan(&p.Body, &p.NA, &p.NAReason, &p.NoAction, &dated, &planned, &p.SignedBy, &art, &p.Status, &p.Confirmed)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if dated.Valid {
			p.Dated = dated.Time.Format("2006-01-02")
		}
		if planned.Valid {
			p.PlannedFor = planned.Time.Format("2006-01-02")
		}
		p.Artefact = art.String
		if q.Prefill != "" {
			eps, err := loadEndpoints(tx, "", c.P.Supplier)
			if err != nil {
				return err
			}
			for _, e := range eps {
				if e.Majority != "" {
					p.Prefill = append(p.Prefill, e)
				}
			}
		}
		p.Artefacts, err = supplierArtefacts(tx, c.P.Supplier)
		return err
	})
	if err != nil {
		return err
	}
	return c.render("portal_question", q.ID+": "+q.Topic, p)
}

func supplierArtefacts(tx *sql.Tx, supplier string) ([]artefactRow, error) {
	rs, err := tx.Query(`SELECT id::text, filename, state, coalesce(pages, 0) FROM pqr.artefact WHERE supplier_id = $1 ORDER BY created_at`, supplier)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []artefactRow
	for rs.Next() {
		var a artefactRow
		if err := rs.Scan(&a.ID, &a.Filename, &a.State, &a.Pages); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rs.Err()
}

func (s *Server) portalAnswer(c *Call) error {
	q, ok := s.Bank.Get(c.R.PathValue("qid"))
	if !ok {
		return ErrNotFound
	}
	f := c.R.PostFormValue
	body := strings.TrimSpace(f("body"))
	if len(body) > 20000 {
		return Bad("The answer is longer than 20,000 characters. Attach a document instead.")
	}
	var dated any
	if v := f("dated"); v != "" {
		d, err := time.Parse("2006-01-02", v)
		if err != nil || d.After(s.now().Add(24*time.Hour)) {
			return Bad("The date should look like 2026-11-28, and not be in the future.")
		}
		dated = d
	}
	var planned any
	if v := f("planned_for"); v != "" && q.Roadmap {
		d, err := time.Parse("2006-01-02", v)
		if err != nil || d.Year() < 2024 || d.Year() > 2045 {
			return Bad("The planned date should look like 2028-06-30.")
		}
		planned = d
	}
	var art any
	if v := f("artefact"); v != "" {
		if !uuidLike(v) {
			return Bad("Choose one of your uploads.")
		}
		art = v
	}
	var confirmed any
	switch f("prefill") {
	case "confirm":
		confirmed = true
	case "correct":
		confirmed = false
		if body == "" {
			return Bad("Say what is different from what we observe.")
		}
	}
	err := c.Tx(func(tx *sql.Tx) error {
		ok, err := asked(tx, c.P.Supplier, q.ID)
		if err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		// Editing a submitted answer makes it a draft again until the next submission.
		_, err = tx.Exec(`INSERT INTO pqr.answer (supplier_id, question_id, body, not_applicable, na_reason, no_action, dated_at, signed_by,
			artefact_id, prefill_confirmed, planned_for, status, updated_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, 'draft', now())
			ON CONFLICT (supplier_id, question_id) DO UPDATE SET body = EXCLUDED.body, not_applicable = EXCLUDED.not_applicable,
			  na_reason = EXCLUDED.na_reason, no_action = EXCLUDED.no_action, dated_at = EXCLUDED.dated_at, signed_by = EXCLUDED.signed_by,
			  artefact_id = EXCLUDED.artefact_id, prefill_confirmed = EXCLUDED.prefill_confirmed, planned_for = EXCLUDED.planned_for,
			  status = 'draft', updated_at = now()`,
			c.P.Supplier, q.ID, body, f("na") == "1", strings.TrimSpace(f("na_reason")), f("no_action") == "1", dated,
			strings.TrimSpace(f("signed_by")), art, confirmed, planned)
		return err
	})
	if err != nil {
		return err
	}
	return c.redirect("/portal/", "Saved as a draft. Submit when you are ready.")
}

// ---------------------------------------------------------------- uploads

func (s *Server) portalUploads(c *Call) error {
	var as []artefactRow
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		as, err = supplierArtefacts(tx, c.P.Supplier)
		return err
	})
	if err != nil {
		return err
	}
	office, err := freecheck.BoolFlag(c.R.Context(), s.DB, "office_conversion")
	if err != nil {
		return err
	}
	return c.render("portal_uploads", "Uploads", map[string]any{"Artefacts": as, "Max": s.Cfg.MaxUpload >> 20, "Office": office})
}

// portalUploadNew records an upload and gives the browser a form that posts
// the file straight to the quarantine bucket: one key, 25 MB at most, for
// five minutes, encrypted with the quarantine key. Nothing in the
// application ever reads the original.
func (s *Server) portalUploadNew(c *Call) error {
	name := strings.TrimSpace(c.R.PostFormValue("filename"))
	if name == "" || len(name) > 200 || strings.ContainsAny(name, "/\\\r\n") {
		return Bad("Name the file you are uploading.")
	}
	if s.Uploads == nil || s.Cfg.QuarantineBucket == "" {
		return Bad("Uploads are not available yet.")
	}
	var id string
	err := c.Tx(func(tx *sql.Tx) error {
		if err := tx.QueryRow(`INSERT INTO pqr.artefact (supplier_id, filename, declared_type, uploaded_by) VALUES ($1, $2, $3, $4) RETURNING id::text`,
			c.P.Supplier, name, c.R.PostFormValue("type"), c.P.User).Scan(&id); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "artefact.create", "artefact:"+id, name)
	})
	if err != nil {
		return err
	}
	form, err := s.Uploads.PresignPost(c.R.Context(), awsapi.PostPolicy{Bucket: s.Cfg.QuarantineBucket, Key: evidence.QuarantineKey(c.P.Supplier, id),
		MaxBytes: s.Cfg.MaxUpload, KMSKeyARN: s.Cfg.QuarantineKey, Expires: 5 * time.Minute,
		RedirectURL: s.Cfg.BaseURL + "/portal/uploads/" + id + "/done"})
	if err != nil {
		return err
	}
	// This page alone may post a form to the quarantine bucket.
	c.W.Header().Set("Content-Security-Policy", strings.Replace(csp, "form-action 'self'", "form-action 'self' "+strings.TrimSuffix(form.URL, "/"), 1))
	var fields [][2]string
	for k, v := range form.Fields {
		fields = append(fields, [2]string{k, v})
	}
	sort.Slice(fields, func(i, j int) bool { return fields[i][0] < fields[j][0] })
	return c.render("portal_upload", "Upload "+name, map[string]any{"URL": form.URL, "Fields": fields, "Name": name, "Max": s.Cfg.MaxUpload >> 20})
}

// portalUploadDone is where the bucket sends the browser after a successful
// upload. The object waits in quarantine; the bucket's event starts
// conversion in the sandbox.
func (s *Server) portalUploadDone(c *Call) error {
	id := c.R.PathValue("id")
	if !uuidLike(id) || c.R.URL.Query().Get("key") != evidence.QuarantineKey(c.P.Supplier, id) {
		return ErrNotFound
	}
	err := c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.artefact SET state = 'quarantine', uploaded_at = now() WHERE id = $1 AND supplier_id = $2 AND state = 'pending'`, id, c.P.Supplier)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return nil // a reload of the page
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "artefact.upload", "artefact:"+id, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/portal/uploads", "Uploaded. It is being converted; most files take a minute.")
}

func (s *Server) portalPage(c *Call) error {
	id := c.R.PathValue("id")
	n, err := strconv.Atoi(c.R.PathValue("n"))
	if err != nil || n < 1 || !uuidLike(id) {
		return ErrNotFound
	}
	var pages int
	if err := c.Tx(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT coalesce(pages, 0) FROM pqr.artefact WHERE id = $1 AND supplier_id = $2 AND state = 'converted'`, id, c.P.Supplier).Scan(&pages)
	}); err != nil {
		return err
	}
	if n > pages || s.Pages == nil {
		return ErrNotFound
	}
	return servePage(c, s.Pages, id, n)
}

// ---------------------------------------------------------------- submission and grants

type reviewPage struct {
	Drafts    []portalItem
	Buyers    [][2]string // tenant id, name
	Artefacts []artefactRow
	Granted   map[string]bool // "tenant" or "tenant:artefact"
}

func (s *Server) portalReview(c *Call) error {
	p := reviewPage{Granted: map[string]bool{}}
	err := c.Tx(func(tx *sql.Tx) error {
		h, err := s.loadPortal(tx, c.P.Supplier)
		if err != nil {
			return err
		}
		for _, it := range h.Items {
			if it.Status == "draft" {
				p.Drafts = append(p.Drafts, it)
			}
		}
		buyers, err := buyersOf(tx, c.P.Supplier)
		if err != nil {
			return err
		}
		for t, n := range buyers {
			p.Buyers = append(p.Buyers, [2]string{t, n})
		}
		sort.Slice(p.Buyers, func(i, j int) bool { return p.Buyers[i][1] < p.Buyers[j][1] })
		if p.Artefacts, err = supplierArtefacts(tx, c.P.Supplier); err != nil {
			return err
		}
		rs, err := tx.Query(`SELECT tenant_id::text, coalesce(artefact_id::text, '') FROM pqr.release_grant WHERE supplier_id = $1 AND revoked_at IS NULL`, c.P.Supplier)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var t, a string
			if err := rs.Scan(&t, &a); err != nil {
				return err
			}
			if a == "" {
				p.Granted[t] = true
			} else {
				p.Granted[t+":"+a] = true
			}
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	return c.render("portal_submit", "Submit answers", p)
}

// portalSubmit submits the drafts, queues them for grading, records
// corrections that contradict an observation for C to resolve, and records
// the release grants chosen: answers to each buyer ticked (the requesting
// buyers are ticked by default), and each upload to each buyer ticked.
func (s *Server) portalSubmit(c *Call) error {
	if err := c.R.ParseForm(); err != nil {
		return Bad("The form could not be read.")
	}
	ansTo := c.R.PostForm["answers_to"]
	artTo := c.R.PostForm["artefact_to"] // tenant:artefact
	var submitted int
	err := c.Tx(func(tx *sql.Tx) error {
		buyers, err := buyersOf(tx, c.P.Supplier)
		if err != nil {
			return err
		}
		rs, err := tx.Query(`UPDATE pqr.answer SET status = 'submitted', submitted_at = now() WHERE supplier_id = $1 AND status = 'draft'
			RETURNING id::text, question_id, artefact_id::text, prefill_confirmed, body`, c.P.Supplier)
		if err != nil {
			return err
		}
		type sub struct {
			id, q, body string
			art         sql.NullString
			conf        sql.NullBool
		}
		var subs []sub
		for rs.Next() {
			var x sub
			if err := rs.Scan(&x.id, &x.q, &x.art, &x.conf, &x.body); err != nil {
				rs.Close()
				return err
			}
			subs = append(subs, x)
		}
		rs.Close()
		submitted = len(subs)
		for _, x := range subs {
			if _, err := tx.Exec(`INSERT INTO pqr.grade_queue (supplier_id, answer_id, artefact_id, question_id) VALUES ($1, $2, $3, $4)
				ON CONFLICT (answer_id) WHERE state = 'queued' DO NOTHING`, c.P.Supplier, x.id, nullable(x.art.String), x.q); err != nil {
				return err
			}
			// Structured evidence goes to its verifier too (Stage 4, E3); a
			// passing verifier's grade supersedes the signer's queue item.
			// A document goes to the extraction agent, whose proposals the
			// signer sees beside the pages.
			stamp := fmt.Sprint(s.now().UnixNano())
			if _, ok := e3.Verifiers[x.q]; ok {
				if err := e3.Enqueue(c.R.Context(), tx, x.id, stamp); err != nil {
					return err
				}
			}
			if x.art.Valid {
				if err := agent.Enqueue(c.R.Context(), tx, x.art.String, stamp); err != nil {
					return err
				}
			}
			if x.conf.Valid && !x.conf.Bool {
				obs, err := observedSummary(tx, c.P.Supplier)
				if err != nil {
					return err
				}
				// A correction that contradicts an observation is for C to resolve, never a silent overwrite.
				if _, err := tx.Exec(`INSERT INTO pqr.contradiction (supplier_id, answer_id, question_id, observed, claimed) VALUES ($1, $2, $3, $4, $5)`,
					c.P.Supplier, x.id, x.q, obs, truncate(x.body, 2000)); err != nil {
					return err
				}
			}
		}
		for _, t := range ansTo {
			if _, ok := buyers[t]; !ok {
				return Bad("You can release answers only to a buyer that asked you.")
			}
			if _, err := tx.Exec(`INSERT INTO pqr.release_grant (supplier_id, tenant_id, granted_by) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`,
				c.P.Supplier, t, c.P.User); err != nil {
				return err
			}
		}
		for _, v := range artTo {
			t, a, ok := strings.Cut(v, ":")
			if _, known := buyers[t]; !ok || !known || !uuidLike(a) {
				return Bad("You can release an upload only to a buyer that asked you.")
			}
			if _, err := tx.Exec(`INSERT INTO pqr.release_grant (supplier_id, tenant_id, artefact_id, granted_by)
				SELECT $1, $2, id, $4 FROM pqr.artefact WHERE id = $3 AND supplier_id = $1 ON CONFLICT DO NOTHING`, c.P.Supplier, t, a, c.P.User); err != nil {
				return err
			}
		}
		var n int
		if err := tx.QueryRow(`SELECT pqr.campaign_submitted()`).Scan(&n); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "answers.submit", "supplier:"+c.P.Supplier,
			fmt.Sprintf("%d answers; released to %d buyers; %d uploads released", submitted, len(ansTo), len(artTo)))
	})
	if err != nil {
		return err
	}
	return c.redirect("/portal/", fmt.Sprintf("Submitted %d answers. The buyers you chose can see them; you can revoke a release at any time.", submitted))
}

// observedSummary is what monitoring confirmed on the supplier's endpoints,
// for a contradiction record.
func observedSummary(tx *sql.Tx, supplier string) (string, error) {
	eps, err := loadEndpoints(tx, "", supplier)
	if err != nil {
		return "", err
	}
	var parts []string
	for _, e := range eps {
		if e.Majority != "" {
			parts = append(parts, e.Host+": "+e.Majority)
		}
	}
	if len(parts) == 0 {
		return "no confirmed observation yet", nil
	}
	return truncate(strings.Join(parts, "; "), 2000), nil
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

type grantRow struct {
	ID, Buyer, Artefact string
	At                  time.Time
	Revoked             sql.NullTime
}

// grantsPage is "Who sees what": the buyers' releases and, since Stage 6,
// the platforms the supplier licenses its graded evidence to.
type grantsPage struct {
	Buyers    []grantRow
	Platforms []platformRow
	Licensed  []platformGrantRow
	Documents []docRow
}

func (s *Server) portalGrants(c *Call) error {
	var p grantsPage
	err := c.Tx(func(tx *sql.Tx) error {
		return s.loadPlatformGrants(c, tx, &p)
	})
	if err != nil {
		return err
	}
	var gs []grantRow
	err = c.Tx(func(tx *sql.Tx) error {
		buyers, err := buyersOf(tx, c.P.Supplier)
		if err != nil {
			return err
		}
		rs, err := tx.Query(`SELECT g.id::text, g.tenant_id::text, coalesce(a.filename, ''), g.granted_at, g.revoked_at FROM pqr.release_grant g
			LEFT JOIN pqr.artefact a ON a.id = g.artefact_id WHERE g.supplier_id = $1 ORDER BY g.revoked_at IS NOT NULL, g.granted_at DESC`, c.P.Supplier)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var g grantRow
			var t string
			if err := rs.Scan(&g.ID, &t, &g.Artefact, &g.At, &g.Revoked); err != nil {
				return err
			}
			g.Buyer = buyers[t]
			gs = append(gs, g)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	p.Buyers = gs
	return c.render("portal_grants", "Who sees what", p)
}

// portalRevoke removes a buyer's access at once: the database's policy reads
// only grants that are not revoked.
func (s *Server) portalRevoke(c *Call) error {
	id := c.R.PathValue("id")
	err := c.Tx(func(tx *sql.Tx) error {
		res, err := tx.Exec(`UPDATE pqr.release_grant SET revoked_at = now() WHERE id = $1 AND supplier_id = $2 AND revoked_at IS NULL`, id, c.P.Supplier)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotFound
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "grant.revoke", "grant:"+id, "")
	})
	if err != nil {
		return err
	}
	return c.redirect("/portal/grants", "Revoked. That buyer no longer sees it.")
}

func (s *Server) portalRatings(c *Call) error {
	var rs []ratingRow
	err := c.Tx(func(tx *sql.Tx) error {
		buyers, err := buyersOf(tx, c.P.Supplier)
		if err != nil {
			return err
		}
		q, err := tx.Query(`SELECT DISTINCT ON (tenant_id) tenant_id::text, computed_at, score::float8, lo::float8, hi::float8, coverage::float8, band, profile, method
			FROM pqr.rating WHERE supplier_id = $1 ORDER BY tenant_id, computed_at DESC`, c.P.Supplier)
		if err != nil {
			return err
		}
		defer q.Close()
		for q.Next() {
			var r ratingRow
			var t string
			if err := q.Scan(&t, &r.At, &r.Score, &r.Lo, &r.Hi, &r.Coverage, &r.Band, &r.Profile, &r.Method); err != nil {
				return err
			}
			r.Reason = buyers[t]
			rs = append(rs, r)
		}
		return q.Err()
	})
	if err != nil {
		return err
	}
	return c.render("portal_ratings", "Your ratings", rs)
}

var _ = http.StatusOK
