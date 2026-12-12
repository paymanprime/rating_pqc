package ratings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/paymanprime/rating_pqc/monitor"
	"github.com/paymanprime/rating_pqc/probe/dnskey"
	"github.com/paymanprime/rating_pqc/probe/mtc"
	"github.com/paymanprime/rating_pqc/probe/oidcprobe"
	"github.com/paymanprime/rating_pqc/probe/samlmeta"
	"github.com/paymanprime/rating_pqc/score"
)

// Role weights of method 1.1's assets (Stage 5 plan, "Defaults"): an
// identity provider the buyer's staff use weighs as a login endpoint; a
// DNSSEC zone as a portal. A provider the buyer has not declared is capped at
// 0.3 by the method, as a discovered endpoint is.
const (
	OmegaIdP  = 0.6
	OmegaZone = 0.3
)

// AssetID names an asset in a snapshot and in its findings.
func AssetID(kind, url, entity string) string {
	id := kind + ":" + strings.TrimPrefix(url, "https://")
	if entity != "" {
		id += "#" + entity
	}
	return id
}

// buildAssets reads method 1.1's assets from monitoring's confirmed state:
// the supplier's zone (DNSSEC), and every identity provider the buyer sees
// for the supplier: one on a sign-in host (Stage 3's OpenID target), one
// discovery found, one the buyer declared. Every method's snapshot carries
// them; methods before 1.1 ignore them and say so.
func buildAssets(ctx context.Context, tx *sql.Tx, in *Input, tenant, supplier string) error {
	type src struct {
		kind, host, path, entity, url string
		declared                      bool
	}
	var srcs []src
	// The zone.
	var domain string
	if err := tx.QueryRowContext(ctx, `SELECT domain FROM pqr.supplier WHERE id = $1`, supplier).Scan(&domain); err != nil {
		return err
	}
	srcs = append(srcs, src{kind: "dnssec", host: domain, url: "https://" + domain, declared: true})
	// Sign-in hosts: Stage 3's OpenID targets at a host's root.
	rs, err := tx.QueryContext(ctx, `SELECT DISTINCT e.host, bool_or(e.tenant_id IS NOT NULL OR er.role IS NOT NULL)
		FROM pqr.endpoint e LEFT JOIN pqr.endpoint_role er ON er.endpoint_id = e.id AND er.tenant_id = $1
		WHERE e.supplier_id = $2 AND e.removed_at IS NULL AND e.protocol = 'tls' AND e.port = 443
		  AND coalesce(er.role, e.role) = 'auth' AND (e.tenant_id IS NULL OR e.tenant_id = $1)
		  AND NOT EXISTS (SELECT 1 FROM pqr.endpoint_exclusion x WHERE x.tenant_id = $1 AND x.endpoint_id = e.id)
		GROUP BY e.host ORDER BY e.host`, tenant, supplier)
	if err != nil {
		return err
	}
	for rs.Next() {
		var x src
		if err := rs.Scan(&x.host, &x.declared); err != nil {
			rs.Close()
			return err
		}
		x.kind, x.url = "oidc", "https://"+x.host
		srcs = append(srcs, x)
	}
	rs.Close()
	// Providers found by discovery or declared by this buyer.
	rs, err = tx.QueryContext(ctx, `SELECT kind, url, entity, tenant_id IS NOT NULL FROM pqr.idp
		WHERE supplier_id = $2 AND removed_at IS NULL AND (tenant_id IS NULL OR tenant_id = $1) ORDER BY kind, url, entity`, tenant, supplier)
	if err != nil {
		return err
	}
	for rs.Next() {
		var x src
		if err := rs.Scan(&x.kind, &x.url, &x.entity, &x.declared); err != nil {
			rs.Close()
			return err
		}
		host, path, ok := splitURL(x.url)
		if !ok {
			continue
		}
		if x.kind == "oidc" {
			path = strings.TrimRight(path, "/")
		}
		x.host, x.path = host, path
		srcs = append(srcs, x)
	}
	if err := rs.Close(); err != nil {
		return err
	}
	// One asset per target; a declaration wins.
	byTarget := map[string]int{}
	var uniq []src
	for _, x := range srcs {
		k := x.kind + "|" + x.host + "|" + x.path + "|" + x.entity
		if i, ok := byTarget[k]; ok {
			uniq[i].declared = uniq[i].declared || x.declared
			continue
		}
		byTarget[k] = len(uniq)
		uniq = append(uniq, x)
	}
	for _, x := range uniq {
		port := 443
		if x.kind == "dnssec" {
			port = 0
		}
		var majority []byte
		var observed sql.NullTime
		err := tx.QueryRowContext(ctx, `SELECT os.majority, os.observed_at FROM pqr.target t JOIN pqr.observation_state os ON os.target_id = t.id
			WHERE t.host = $1 AND t.port = $2 AND t.protocol = $3 AND t.path = $4 AND t.entity = $5`, x.host, port, x.kind, x.path, x.entity).
			Scan(&majority, &observed)
		if errors.Is(err, sql.ErrNoRows) {
			continue // not a target yet
		}
		if err != nil {
			return err
		}
		if len(majority) == 0 || !observed.Valid || observed.Time.After(in.Snapshot.AsOf) {
			continue // not observed yet
		}
		var o monitor.Obs
		if err := json.Unmarshal(majority, &o); err != nil {
			return err
		}
		if monitor.Failed(o.Class) {
			continue
		}
		var a *score.Asset
		switch x.kind {
		case "dnssec":
			var r dnskey.Result
			if !fact(o, "dnskey", &r) {
				continue
			}
			a, _ = dnskey.Asset(&r, AssetID("dnssec", x.url, ""), OmegaZone)
		case "oidc":
			var r oidcprobe.Result
			if !fact(o, "oidc", &r) {
				continue
			}
			a, _ = oidcprobe.Asset(&r, AssetID("oidc", x.url, ""), OmegaIdP, x.declared)
		case "saml":
			var r samlmeta.Result
			if !fact(o, "saml", &r) {
				continue
			}
			a, _ = samlmeta.Asset(&r, AssetID("saml", x.url, x.entity), OmegaIdP, x.declared)
		}
		if a == nil {
			continue // unsigned, an island, or no key the profile can score: reported by monitoring, not scored
		}
		a.ObservedAt = observed.Time
		in.Snapshot.Assets = append(in.Snapshot.Assets, *a)
	}
	sort.Slice(in.Snapshot.Assets, func(i, j int) bool { return in.Snapshot.Assets[i].ID < in.Snapshot.Assets[j].ID })
	return nil
}

// fact decodes one of an observation's facts.
func fact(o monitor.Obs, name string, v any) bool {
	f, ok := o.Facts[name]
	if !ok {
		return false
	}
	b, err := json.Marshal(f)
	if err != nil {
		return false
	}
	return json.Unmarshal(b, v) == nil
}

func splitURL(u string) (host, path string, ok bool) {
	rest, ok := strings.CutPrefix(u, "https://")
	if !ok || rest == "" {
		return "", "", false
	}
	host, path, _ = strings.Cut(rest, "/")
	if path != "" {
		path = "/" + path
	}
	return host, path, host != ""
}

// mtcFound reads an MTC detection's observation: the leaf the server sent
// when asked for an MTC CA's trust anchor, if it was one.
func mtcFound(detail []byte) (*score.MTC, error) {
	var o monitor.Obs
	if err := json.Unmarshal(detail, &o); err != nil {
		return nil, fmt.Errorf("ratings: MTC observation: %w", err)
	}
	var r mtc.Result
	if !fact(o, "mtc", &r) || !r.Found() {
		return nil, nil
	}
	return &score.MTC{TrustAnchor: r.Requested, LogNumber: r.Leaf.LogNumber, Index: r.Leaf.Index}, nil
}
