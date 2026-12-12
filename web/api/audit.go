package api

import (
	"bytes"
	"database/sql"
	"net/http"
	"strconv"

	"github.com/paymanprime/rating_pqc/auditchain"
	"github.com/paymanprime/rating_pqc/auditlog"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// The audit-log export for a SIEM (Stage 6 plan, "The export"; T-3): a key
// with the audit scope pulls the tenant's chain as OCSF API Activity JSON
// lines after the last seq it holds, and the checkpoints covering them;
// the published verifier (auditlog) checks both. The tenant's audit_export
// flag (the Enterprise tier) must be on.

func (s *Server) auditOn(c *Call) error {
	var on bool
	if err := c.Tx(func(tx *sql.Tx) error {
		return tx.QueryRowContext(c.R.Context(), `SELECT EXISTS (SELECT 1 FROM pqr.tenant_flag WHERE tenant_id = $1 AND flag = 'audit_export' AND enabled)`,
			c.P.Tenant).Scan(&on)
	}); err != nil {
		return err
	}
	if !on {
		return fail(http.StatusForbidden, "audit_export_off", "The audit-log export is part of the Enterprise tier, and is not turned on for your organisation.")
	}
	return nil
}

func seqParam(c *Call, name string, def int64) (int64, error) {
	v := c.R.URL.Query().Get(name)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, fail(http.StatusBadRequest, "invalid", "%s is a sequence number, 0 or more.", name)
	}
	return n, nil
}

// auditEvents is one page of records after `after`, as JSON lines.
func (s *Server) auditEvents(c *Call) error {
	if err := s.auditOn(c); err != nil {
		return err
	}
	after, err := seqParam(c, "after", 0)
	if err != nil {
		return err
	}
	limit, err := seqParam(c, "limit", 1000)
	if err != nil || limit < 1 || limit > auditchain.MaxPage {
		return fail(http.StatusBadRequest, "invalid", "limit is 1 to %d.", auditchain.MaxPage)
	}
	var buf bytes.Buffer
	var last int64
	var head auditchain.Head
	// The tenant's chain, read as the worker acting for it: the key's own
	// role (viewer or analyst) does not read the audit log in the portal.
	err = tenancy.Tx(c.R.Context(), s.DB, tenancy.ForTenant(c.P.Tenant), func(tx *sql.Tx) error {
		var err error
		if last, _, err = auditchain.Export(c.R.Context(), tx, c.P.Tenant, after, int(limit), &buf); err != nil {
			return err
		}
		head, err = auditchain.HeadOf(c.R.Context(), tx, c.P.Tenant)
		return err
	})
	if err != nil {
		return err
	}
	h := c.W.Header()
	h.Set("Content-Type", "application/x-ndjson")
	h.Set("PQR-Audit-Last-Seq", strconv.FormatInt(last, 10))
	h.Set("PQR-Audit-Head-Seq", strconv.FormatInt(head.Seq, 10))
	c.W.WriteHeader(http.StatusOK)
	_, err = c.W.Write(buf.Bytes())
	return err
}

// AuditCheckpoints is the checkpoints answer.
type AuditCheckpoints struct {
	Tenant      string                `json:"tenant_id"`
	After       int64                 `json:"after"`
	Through     int64                 `json:"through"`
	Checkpoints []auditlog.Checkpoint `json:"checkpoints"`
}

func (s *Server) auditCheckpoints(c *Call) error {
	if err := s.auditOn(c); err != nil {
		return err
	}
	after, err := seqParam(c, "after", 0)
	if err != nil {
		return err
	}
	through, err := seqParam(c, "through", 1<<62)
	if err != nil {
		return err
	}
	out := AuditCheckpoints{Tenant: c.P.Tenant, After: after, Through: through}
	err = tenancy.Tx(c.R.Context(), s.DB, tenancy.ForTenant(c.P.Tenant), func(tx *sql.Tx) error {
		var err error
		out.Checkpoints, err = auditchain.Checkpoints(c.R.Context(), tx, c.P.Tenant, after, through)
		return err
	})
	if err != nil {
		return err
	}
	writeJSON(c.W, http.StatusOK, out)
	return nil
}
