package app

import (
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"github.com/paymanprime/rating_pqc/auditchain"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// The audit log (Stage 6 plan, "Enterprise tier: the audit log and its
// export"): the owner sees the chain's head and its last signed checkpoint,
// downloads the chain as OCSF JSON lines with its checkpoints, and, in the
// Enterprise tier, names a bucket of the organisation's own for the daily
// delivery. A SIEM pulls through the API with an audit-scoped key.
func (s *Server) auditRoutes() []Route {
	return []Route{
		{"GET", "/app/audit", OwnerOnly, "", s.auditPage},
		{"GET", "/app/audit/export.jsonl", OwnerOnly, "", s.auditJSONL},
		{"GET", "/app/audit/checkpoints.json", OwnerOnly, "", s.auditCheckpointsJSON},
		{"POST", "/app/audit/destination", OwnerOnly, "audit_export", s.auditDestination},
	}
}

type auditPage struct {
	Tenant     string
	Head       auditchain.Head
	LegacySeq  int64
	LegacyHash string
	Enterprise bool
	Dest       *auditDest
	Policy     string // the bucket policy statement that admits our worker
}

type auditDest struct {
	Bucket, Prefix, LastError string
	LastSeq                   int64
	LastAt, Disabled          sql.NullTime
}

func (s *Server) auditPage(c *Call) error {
	p := auditPage{Tenant: c.P.Tenant}
	err := c.Tx(func(tx *sql.Tx) error {
		var err error
		if p.Head, err = auditchain.HeadOf(c.R.Context(), tx, c.P.Tenant); err != nil {
			return err
		}
		var h []byte
		if err := tx.QueryRow(`SELECT seq, hash FROM audit.legacy`).Scan(&p.LegacySeq, &h); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		p.LegacyHash = hex.EncodeToString(h)
		if err := tx.QueryRow(`SELECT EXISTS (SELECT 1 FROM pqr.tenant_flag WHERE tenant_id = $1 AND flag = 'audit_export' AND enabled)`,
			c.P.Tenant).Scan(&p.Enterprise); err != nil {
			return err
		}
		var d auditDest
		err = tx.QueryRow(`SELECT bucket, prefix, last_seq, last_at, last_error, disabled_at FROM pqr.audit_destination WHERE tenant_id = $1`,
			c.P.Tenant).Scan(&d.Bucket, &d.Prefix, &d.LastSeq, &d.LastAt, &d.LastError, &d.Disabled)
		if err == nil {
			p.Dest = &d
		} else if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	p.Policy = auditPolicy(s.AuditRole, p.Tenant, p.Dest)
	return c.render("audit", "Audit log", p)
}

func afterParam(c *Call) (int64, error) {
	v := c.R.URL.Query().Get("after")
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, Bad("after is a sequence number, 0 or more.")
	}
	return n, nil
}

// auditJSONL is the chain after `after`, whole, as OCSF JSON lines.
func (s *Server) auditJSONL(c *Call) error {
	after, err := afterParam(c)
	if err != nil {
		return err
	}
	h := c.W.Header()
	h.Set("Content-Type", "application/x-ndjson")
	h.Set("Content-Disposition", `attachment; filename="audit-`+c.P.Tenant+`.jsonl"`)
	h.Set("Cache-Control", "private, no-store")
	return c.Tx(func(tx *sql.Tx) error {
		for {
			last, n, err := auditchain.Export(c.R.Context(), tx, c.P.Tenant, after, auditchain.MaxPage, c.W)
			if err != nil || n == 0 {
				return err
			}
			after = last
		}
	})
}

func (s *Server) auditCheckpointsJSON(c *Call) error {
	after, err := afterParam(c)
	if err != nil {
		return err
	}
	var out any
	err = c.Tx(func(tx *sql.Tx) error {
		cps, err := auditchain.Checkpoints(c.R.Context(), tx, c.P.Tenant, after, 1<<62)
		out = map[string]any{"tenant_id": c.P.Tenant, "after": after, "checkpoints": cps}
		return err
	})
	if err != nil {
		return err
	}
	c.W.Header().Set("Content-Type", "application/json")
	c.W.Header().Set("Content-Disposition", `attachment; filename="audit-checkpoints-`+c.P.Tenant+`.json"`)
	c.W.Header().Set("Cache-Control", "private, no-store")
	return json.NewEncoder(c.W).Encode(out)
}

func (s *Server) auditDestination(c *Call) error {
	bucket := strings.ToLower(strings.TrimSpace(c.R.PostFormValue("bucket")))
	off := c.R.PostFormValue("off") == "1"
	err := c.Tx(func(tx *sql.Tx) error {
		if off {
			if _, err := tx.Exec(`UPDATE pqr.audit_destination SET disabled_at = coalesce(disabled_at, now()) WHERE tenant_id = $1`, c.P.Tenant); err != nil {
				return err
			}
			return tenancy.Audit(c.R.Context(), tx, c.P, "audit_destination.disable", "tenant:"+c.P.Tenant, "")
		}
		if !bucketRE(bucket) {
			return Bad("Give the bucket's name: 3 to 63 lower-case letters, digits, dots and hyphens.")
		}
		if _, err := tx.Exec(`INSERT INTO pqr.audit_destination (tenant_id, bucket, created_by) VALUES ($1, $2, $3)
			ON CONFLICT (tenant_id) DO UPDATE SET bucket = EXCLUDED.bucket, disabled_at = NULL, last_error = ''`, c.P.Tenant, bucket, c.P.User); err != nil {
			return err
		}
		return tenancy.Audit(c.R.Context(), tx, c.P, "audit_destination.update", "tenant:"+c.P.Tenant, "s3://"+bucket+"/pqr-audit/")
	})
	if err != nil {
		var ue *userError
		if errors.As(err, &ue) {
			return err
		}
		if strings.Contains(err.Error(), "audit_destination_bucket_check") {
			return Bad("That is not a valid bucket name.")
		}
		return err
	}
	msg := "Saved. Records are delivered daily from tomorrow, starting where the last delivery stopped."
	if off {
		msg = "Daily delivery is off."
	}
	return c.redirect("/app/audit", msg)
}

func bucketRE(b string) bool {
	if len(b) < 3 || len(b) > 63 || strings.Contains(b, "..") {
		return false
	}
	for i, r := range b {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || ((r == '.' || r == '-') && i > 0 && i < len(b)-1)
		if !ok {
			return false
		}
	}
	return true
}

// auditPolicy is the statement a customer adds to its bucket's policy: our
// worker role may put objects under this tenant's own prefix and nowhere
// else, so a bucket admits only the organisation it was set up for, even if
// another organisation names it.
func auditPolicy(role, tenant string, d *auditDest) string {
	if role == "" {
		return ""
	}
	bucket, prefix := "YOUR-BUCKET", "pqr-audit/"
	if d != nil {
		bucket, prefix = d.Bucket, d.Prefix
	}
	st := map[string]any{
		"Sid":       "PQCSupplierRatingsAuditDelivery",
		"Effect":    "Allow",
		"Principal": map[string]string{"AWS": role},
		"Action":    "s3:PutObject",
		"Resource":  "arn:aws:s3:::" + bucket + "/" + prefix + tenant + "/*",
	}
	b, _ := json.MarshalIndent(st, "", "  ")
	return string(b)
}
