package app

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/paymanprime/rating_pqc/offline"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// The on-premises verifier (Stage 6 plan, "The on-premises verifier";
// O-1): a buyer (Enterprise) or a supplier asks for a signed batch of
// challenges for endpoints we cannot reach, runs the signed bundle inside
// its network, and uploads the run log before the deadline. A buyer's run
// is graded E4, a supplier's E3. The batch and the log are the operator's
// to read before anything leaves its network.
func (s *Server) onpremRoutes() []Route {
	var rs []Route
	for _, side := range []struct {
		prefix     string
		read, edit Who
		flag       string
	}{{"/app/onprem", BuyerRead, BuyerWrite, "onprem"}, {"/portal/onprem", SupplierWho, SupplierWho, ""}} {
		rs = append(rs,
			Route{"GET", side.prefix, side.read, side.flag, s.onpremPage},
			Route{"POST", side.prefix, side.edit, side.flag, s.onpremIssue},
			Route{"GET", side.prefix + "/{id}/batch.json", side.read, side.flag, s.onpremFile},
			Route{"GET", side.prefix + "/{id}/batch.sig", side.read, side.flag, s.onpremFile},
			Route{"POST", side.prefix + "/{id}/upload", side.edit, side.flag, s.onpremUpload},
		)
	}
	return rs
}

func onpremBase(c *Call) string {
	if c.P.Supplier != "" {
		return "/portal/onprem"
	}
	return "/app/onprem"
}

type batchRow struct {
	ID, Supplier, Operator, State, Refusal string
	Endpoints, Attempts, Refusals          int
	Issued, Expires, Deadline              time.Time
	Uploaded                               sql.NullTime
	Results                                []offline.Result
}

type onpremPage struct {
	Base      string
	Batches   []batchRow
	Suppliers []supplierOpt // a buyer's list
	Image     string        // the bundle image, by digest
	CanIssue  bool
}

type supplierOpt struct{ ID, Name string }

func (s *Server) onpremPage(c *Call) error {
	if s.OnPrem == nil {
		return ErrNotFound
	}
	p := onpremPage{Base: onpremBase(c), Image: s.OnPremImage, CanIssue: c.P.Supplier != "" || c.P.Role == tenancy.Owner || c.P.Role == tenancy.Analyst}
	err := c.Tx(func(tx *sql.Tx) error {
		rs, err := tx.Query(`SELECT b.id::text, s.name, b.operator, b.state, b.last_refusal, b.endpoints, b.attempts, b.refusals,
			  b.issued_at, b.expires_at, b.deadline, b.uploaded_at, coalesce(b.results, '[]')
			FROM pqr.offline_batch b JOIN pqr.supplier s ON s.id = b.supplier_id ORDER BY b.issued_at DESC LIMIT 100`)
		if err != nil {
			return err
		}
		for rs.Next() {
			var b batchRow
			var res []byte
			if err := rs.Scan(&b.ID, &b.Supplier, &b.Operator, &b.State, &b.Refusal, &b.Endpoints, &b.Attempts, &b.Refusals,
				&b.Issued, &b.Expires, &b.Deadline, &b.Uploaded, &res); err != nil {
				rs.Close()
				return err
			}
			_ = json.Unmarshal(res, &b.Results)
			p.Batches = append(p.Batches, b)
		}
		rs.Close()
		if c.P.Supplier != "" {
			return nil
		}
		rs, err = tx.Query(`SELECT s.id::text, s.name FROM pqr.tenant_supplier ts JOIN pqr.supplier s ON s.id = ts.supplier_id
			WHERE ts.tenant_id = $1 ORDER BY s.name`, c.P.Tenant)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var o supplierOpt
			if err := rs.Scan(&o.ID, &o.Name); err != nil {
				return err
			}
			p.Suppliers = append(p.Suppliers, o)
		}
		return rs.Err()
	})
	if err != nil {
		return err
	}
	return c.render("onprem", "On-premises verifier", p)
}

// parseTargets reads one endpoint a line: its name, optionally with its
// port, then optionally the address to dial inside the network.
func parseTargets(text string) ([]offline.Target, error) {
	var ts []offline.Target
	for i, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) > 2 {
			return nil, fmt.Errorf("line %d: a name, then an address if it differs", i+1)
		}
		t := offline.Target{Endpoint: strings.ToLower(f[0]), Port: 443}
		if h, p, err := net.SplitHostPort(f[0]); err == nil {
			n, err := strconv.Atoi(p)
			if err != nil || n < 1 || n > 65535 {
				return nil, fmt.Errorf("line %d: port %q", i+1, p)
			}
			t.Endpoint, t.Port = strings.ToLower(h), n
		}
		if len(f) == 2 {
			if _, _, err := net.SplitHostPort(f[1]); err != nil {
				return nil, fmt.Errorf("line %d: the address is host:port", i+1)
			}
			t.Addr = f[1]
		}
		ts = append(ts, t)
		if len(ts) > offline.MaxTargets {
			return nil, fmt.Errorf("at most %d endpoints a batch", offline.MaxTargets)
		}
	}
	if len(ts) == 0 {
		return nil, errors.New("list at least one endpoint")
	}
	return ts, nil
}

func (s *Server) onpremIssue(c *Call) error {
	if s.OnPrem == nil {
		return ErrNotFound
	}
	sup := c.P.Supplier
	if sup == "" {
		sup = c.R.PostFormValue("supplier")
		if !uuidLike(sup) {
			return Bad("Choose a supplier from your list.")
		}
	}
	ts, err := parseTargets(c.R.PostFormValue("endpoints"))
	if err != nil {
		return Bad("Endpoints: %s.", err.Error())
	}
	attempts, _ := strconv.Atoi(c.R.PostFormValue("attempts"))
	days, _ := strconv.Atoi(c.R.PostFormValue("days"))
	if attempts < 1 || attempts > offline.MaxAttempts || days < 1 || days > 14 {
		return Bad("Choose 1 to %d attempts per endpoint and 1 to 14 days to run the batch.", offline.MaxAttempts)
	}
	id, err := s.OnPrem.Issue(c.R.Context(), c.P, sup, ts, attempts, days)
	if err != nil {
		msg := err.Error()
		switch {
		case strings.Contains(msg, "is not one of the supplier"):
			return Bad("%s. List endpoints we hold for the supplier%s.", trimPQ(msg), map[bool]string{true: " (declare internal ones on the supplier's page first)", false: ""}[c.P.Supplier == ""])
		case strings.Contains(msg, "listed twice"), strings.Contains(msg, "a batch has"):
			return Bad("%s.", msg)
		case strings.Contains(msg, "not allowed"), strings.Contains(msg, "Enterprise"):
			return Bad("You cannot ask for a batch for that supplier.")
		}
		return err
	}
	return c.redirect(onpremBase(c), "Batch "+id[:8]+" made. It is signed within a few minutes; then download it and the bundle.")
}

func trimPQ(s string) string { return strings.TrimPrefix(s, "pq: ") }

func (s *Server) onpremFile(c *Call) error {
	if s.OnPrem == nil {
		return ErrNotFound
	}
	id := c.R.PathValue("id")
	var bj, sig []byte
	err := c.Tx(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT batch_json, signed FROM pqr.offline_batch WHERE id = $1 AND signed IS NOT NULL`, id).Scan(&bj, &sig)
	})
	if err != nil {
		return err
	}
	body, name := bj, "batch-"+id[:8]+".json"
	if strings.HasSuffix(c.R.URL.Path, ".sig") {
		body, name = sig, "batch-"+id[:8]+".sig"
	}
	c.W.Header().Set("Content-Type", "application/json")
	c.W.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	_, err = c.W.Write(body)
	return err
}

func (s *Server) onpremUpload(c *Call) error {
	if s.OnPrem == nil {
		return ErrNotFound
	}
	f, _, err := c.R.FormFile("log")
	if err != nil {
		return Bad("Choose the run log the bundle wrote.")
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, offline.MaxLog+1))
	if err != nil {
		return err
	}
	out, err := s.OnPrem.Accept(c.R.Context(), c.P, c.R.PathValue("id"), raw)
	if errors.Is(err, offline.ErrRefused) {
		return &userError{http.StatusUnprocessableEntity, "The upload was refused and nothing was spent: " + strings.TrimPrefix(err.Error(), "upload refused: ") +
			". Upload the log as the bundle wrote it."}
	}
	if err != nil {
		return err
	}
	ok := 0
	for _, r := range out.Results {
		if r.Succeeded > 0 {
			ok++
		}
	}
	return c.redirect(onpremBase(c), fmt.Sprintf("Accepted: %d of %d endpoints proved.", ok, len(out.Results)))
}
