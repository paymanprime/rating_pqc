package app

import (
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/evidence"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// U-02, the route matrix: every route, every role, two seeded tenants. No
// response shows an identifier its principal may not see; no request with
// another tenant's or supplier's identifier succeeds or changes their rows;
// every route enforces its role and its CSRF check.

// fill expands a route pattern into concrete paths: each {id} becomes every
// seeded identifier plus a random and a malformed one.
func (w *world) fill(pattern string) []string {
	p := strings.TrimSuffix(pattern, "{$}")
	paths := []string{p}
	expand := func(name string, vals []string) {
		var out []string
		for _, path := range paths {
			if !strings.Contains(path, "{"+name+"}") {
				out = append(out, path)
				continue
			}
			for _, v := range vals {
				out = append(out, strings.Replace(path, "{"+name+"}", v, 1))
			}
		}
		paths = out
	}
	var ids []string
	for _, v := range w.ids {
		ids = append(ids, v)
	}
	sort.Strings(ids)
	ids = append(ids, "00000000-0000-4000-8000-000000000000", "not-a-uuid")
	expand("id", ids)
	var kids []string
	for _, v := range w.ids {
		if len(v) == 24 {
			kids = append(kids, v)
		}
	}
	sort.Strings(kids)
	expand("kid", append(kids, "c3c3c3c3c3c3c3c3c3c3c3c3", "not-a-key"))
	expand("qid", []string{"L1", "T3", "A5", "X1", "ZZ9"})
	expand("vid", []string{"v0001", "v0002", "v9999", "v0001^x"}) // Stage 5: the connector's vendors
	expand("gid", []string{"grp_BETA-DIR", "grp_none", "grp^x"})  // Stage 6: directory groups
	expand("n", []string{"1", "3"})
	var toks []string
	for _, k := range []string{"cAX", "cAS", "cBX", "cBS"} {
		toks = append(toks, evidence.CampaignToken(w.s.Cfg.TokenKey, w.ids[k]))
	}
	expand("token", append(toks, "bogus-token", evidence.CampaignToken([]byte(strings.Repeat("x", 32)), w.ids["cAX"])))
	return paths
}

// capability returns the group a path's campaign token speaks for: whoever
// holds a campaign link may see what that campaign's supplier contact sees
// of it.
func (w *world) capability(path string) string {
	for k, g := range map[string]string{"cAX": gSX, "cAS": gSA, "cBX": gSX, "cBS": gSB} {
		if strings.Contains(path, evidence.CampaignToken(w.s.Cfg.TokenKey, w.ids[k])) {
			return g
		}
	}
	return ""
}

// leaks lists the markers in a response that none of the groups may see.
// A marker the request itself carried (a page echoing its own path) tells
// the caller nothing new.
func (w *world) leaks(path string, r resp, groups ...string) []string {
	text := r.body + "\n" + r.loc
	var out []string
	for m := range w.markers {
		if !strings.Contains(text, m) || strings.Contains(path, m) {
			continue
		}
		ok := false
		for _, g := range groups {
			if g != "" && w.visible(g, m) {
				ok = true
			}
		}
		if !ok {
			out = append(out, m)
		}
	}
	sort.Strings(out)
	return out
}

// foreignIn reports a seeded identifier in the path that the group may not see.
func (w *world) foreignIn(path, group string) string {
	for k, v := range w.ids {
		if strings.Contains(path, v) && !w.visible(group, v) {
			return k
		}
	}
	return ""
}

// forms gives the values a POST sends. Fields naming another object get an
// identifier from the pool: one the principal may see, or one it may not.
func (w *world) form(group string, own bool) url.Values {
	pick := func(prefix string) string {
		var keys []string
		for k := range w.ids {
			if strings.HasPrefix(k, prefix) && len(k) <= 4 {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		for _, k := range keys {
			if w.visible(group, w.ids[k]) == own {
				return w.ids[k]
			}
		}
		return ""
	}
	v := url.Values{}
	for k, x := range map[string]string{
		"tier": "2", "service": "software", "label": "new-label", "required_by": "2028-01-01", "endpoint": "new.example.com:8443/tls",
		"reason": "a reason", "years": "3", "email": "new@example.com", "zone": "Europe/London", "date": "2030-01-02", "role": "analyst",
		"name": "New Person", "profile": "cnsa-aligned", "z": "6", "from": "Sender", "body": "an answer", "dated": "2026-11-01",
		"signed_by": "CISO", "filename": "doc.pdf", "type": "application/pdf", "rubric": "1", "grade": "1", "passage": "p1 l2",
		"resolution": "claim upheld", "prefill": "confirm", "as_of": "2026-12-01", "fix_by": "2027-06-30", "notice": "30", "days": "90", "scope": "write",
		"url": "https://hooks.new-pqr-test.com/in", "event_rating_changed": "on", "kind": "oidc",
	} {
		v.Set(k, x)
	}
	v.Set("supplier", pick("s"))
	v.Set("user", pick("u"))
	v.Set("artefact", pick("f"))
	if t := pick("t"); t != "" {
		v.Set("answers_to", t)
		if f := pick("f"); f != "" {
			v.Set("artefact_to", t+":"+f)
		}
	}
	return v
}

// digest summarises every row the group must not change.
func (w *world) digest(group string) string {
	t, s := w.tenant[group], w.sup[group]
	var d string
	err := w.su.QueryRow(`SELECT md5(coalesce(string_agg(x, '|' ORDER BY x), '')) FROM (
		SELECT 't' || row(t.*)::text x FROM pqr.tenant t WHERE id IS DISTINCT FROM $1::uuid OR $1 IS NULL
		UNION ALL SELECT 'tf' || row(f.*)::text FROM pqr.tenant_flag f WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'u' || row(u.id, u.email, u.role, u.tenant_id, u.supplier_id, u.removed_at)::text FROM pqr.app_user u
		  WHERE u.tenant_id IS DISTINCT FROM $1::uuid AND u.supplier_id IS DISTINCT FROM $2::uuid
		UNION ALL SELECT 'ts' || row(x.*)::text FROM pqr.tenant_supplier x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'e' || row(e.*)::text FROM pqr.endpoint e WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'df' || row(x.*)::text FROM pqr.data_flow x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'ex' || row(x.*)::text FROM pqr.endpoint_exclusion x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'c' || row(c.id, c.tenant_id, c.supplier_id, c.contact_email, c.send_at, c.sent_at, c.cancelled_at,
		  CASE WHEN c.supplier_id = $2::uuid THEN NULL ELSE c.submitted_at END)::text FROM pqr.campaign c WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'ci' || row(x.*)::text FROM pqr.campaign_item x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'r' || row(r.id, r.score)::text FROM pqr.rating r WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'ak' || row(k.id, k.name, k.revoked_at, k.expires_at)::text FROM pqr.api_key k WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'wh' || row(h.id, h.url, h.events, h.secret, h.disabled_at)::text FROM pqr.webhook h WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'xp' || row(x.id, x.state)::text FROM pqr.export x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'i' || row(i.*)::text FROM pqr.idp i WHERE tenant_id IS DISTINCT FROM $1::uuid AND tenant_id IS NOT NULL
		UNION ALL SELECT 'cn' || row(x.id, x.base_url, x.client_id, x.secret, x.mapping, x.source, x.disabled_at)::text FROM pqr.connector x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'cv' || row(x.*)::text FROM pqr.connector_vendor x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'cp' || row(x.*)::text FROM pqr.custom_profile x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'ad' || row(x.*)::text FROM pqr.audit_destination x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'dd' || row(x.*)::text FROM pqr.dsync_directory x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'dr' || row(x.*)::text FROM pqr.dsync_group_role x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'du' || row(x.*)::text FROM pqr.dsync_user x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'dh' || row(x.*)::text FROM pqr.dsync_hold x WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'aks' || row(k.id, k.service)::text FROM pqr.api_key k WHERE tenant_id IS DISTINCT FROM $1::uuid
		UNION ALL SELECT 'pg' || row(x.*)::text FROM pqr.platform_grant x WHERE supplier_id IS DISTINCT FROM $2::uuid
		UNION ALL SELECT 'ob' || row(x.id, x.state, x.refusals)::text FROM pqr.offline_batch x
		  WHERE x.tenant_id IS DISTINCT FROM $1::uuid AND (x.tenant_id IS NOT NULL OR x.supplier_id IS DISTINCT FROM $2::uuid)
		UNION ALL SELECT 'a' || row(a.*)::text FROM pqr.artefact a WHERE supplier_id IS DISTINCT FROM $2::uuid
		UNION ALL SELECT 'an' || row(a.*)::text FROM pqr.answer a WHERE supplier_id IS DISTINCT FROM $2::uuid
		UNION ALL SELECT 'g' || row(g.*)::text FROM pqr.release_grant g WHERE supplier_id IS DISTINCT FROM $2::uuid
		UNION ALL SELECT 'x' || row(x.*)::text FROM pqr.contradiction x WHERE supplier_id IS DISTINCT FROM $2::uuid AND $3
		UNION ALL SELECT 'q' || row(q.*)::text FROM pqr.grade_queue q WHERE supplier_id IS DISTINCT FROM $2::uuid AND $3
		UNION ALL SELECT 's' || row(x.hash, x.revoked_at)::text FROM pqr.session x JOIN pqr.app_user u ON u.id = x.user_id
		  WHERE u.tenant_id IS DISTINCT FROM $1::uuid AND u.supplier_id IS DISTINCT FROM $2::uuid
	) q`, nullable(t), nullable(s), group != gSt).Scan(&d)
	if err != nil {
		w.t.Fatal(err)
	}
	return d
}

// expect is the status a principal should get from a route before any
// handler runs: the role check.
func expect(rt Route, p principal) (int, string) {
	switch {
	case rt.Who == Public:
		return 0, ""
	case rt.Who == StaffWho && p.group != gSt:
		return http.StatusSeeOther, "/staff/signin"
	case rt.Who == StaffWho:
		return 0, ""
	case p.user == "" && rt.Method == http.MethodGet:
		return http.StatusSeeOther, "/app/signin"
	case p.user == "":
		return http.StatusUnauthorized, ""
	}
	roles := map[string]string{"uAo": "owner", "uAa": "analyst", "uAv": "viewer", "uBo": "owner", "uBv": "viewer"}
	role := roles[p.name]
	if role == "" {
		role = "supplier"
	}
	if !rt.Who.allows(tenancy.Role(role)) {
		return http.StatusForbidden, ""
	}
	return 0, ""
}

func TestRouteMatrix(t *testing.T) {
	w := newWorld(t)
	routes := w.s.Routes()
	var requests, gets, posts int
	fail := func(format string, a ...any) {
		t.Helper()
		t.Errorf(format, a...)
	}
	check := func(p principal, rt Route, path string, r resp, foreign bool) {
		t.Helper()
		groups := []string{p.group, w.capability(path)}
		if l := w.leaks(path, r, groups...); len(l) > 0 {
			fail("%s %s %s: shows %v", p.name, rt.Method, path, l)
		}
		if code, loc := expect(rt, p); code != 0 {
			if r.code != code || !strings.HasPrefix(r.loc, loc) {
				fail("%s %s %s: got %d %s, want %d %s", p.name, rt.Method, path, r.code, r.loc, code, loc)
			}
			return
		}
		if r.code >= 500 {
			fail("%s %s %s: %d", p.name, rt.Method, path, r.code)
		}
		if foreign && (r.code == http.StatusOK || (r.code == http.StatusSeeOther && rt.Method == http.MethodPost)) {
			fail("%s %s %s: accepted another party's identifier (%d %s)", p.name, rt.Method, path, r.code, r.loc)
		}
	}

	// 1. Every GET, every principal, every identifier.
	for _, p := range w.people {
		for _, rt := range routes {
			if rt.Method != http.MethodGet || rt.Path == "/staff/signin" || rt.Path == "/staff/callback" {
				continue
			}
			for _, path := range w.fill(rt.Path) {
				r := w.as(p).get(path)
				requests++
				gets++
				check(p, rt, path, r, w.foreignIn(path, p.group) != "" && strings.Contains(rt.Path, "{id}"))
			}
		}
	}

	// 2. Every POST with another party's identifiers, in the path and in the
	// form: refused, nothing shown, and nothing of theirs changed.
	for _, p := range w.people {
		for _, rt := range routes {
			if rt.Method != http.MethodPost || rt.Path == "/app/suppliers/import" {
				continue
			}
			for _, path := range w.fill(rt.Path) {
				foreignPath := w.foreignIn(path, p.group) != ""
				if !foreignPath && strings.Contains(rt.Path, "{id}") {
					continue // own identifiers: step 3
				}
				before := ""
				if p.group != "" {
					before = w.digest(p.group)
				}
				form := w.form(p.group, false)
				if rt.Path == "/app/signout" || rt.Path == "/staff/signout" {
					form = url.Values{}
				}
				r := w.as(p).post(path, form)
				requests++
				posts++
				check(p, rt, path, r, foreignPath && strings.Contains(rt.Path, "{id}"))
				if p.group != "" {
					if after := w.digest(p.group); after != before {
						fail("%s POST %s with foreign values changed another party's rows (%d %s)", p.name, path, r.code, r.loc)
					}
				}
			}
		}
	}

	// 3. CSRF: every POST without the token, or with another session's, is
	// refused before the handler runs.
	for _, p := range w.people {
		for _, rt := range routes {
			if rt.Method != http.MethodPost {
				continue
			}
			code, _ := expect(rt, p)
			if code != 0 {
				continue
			}
			path := w.fill(rt.Path)[0]
			other := w.as(p).csrf
			for _, tok := range []string{"", "forged", other} {
				c := w.as(p)
				if tok == other && (p.group == gSt || p.user == "") {
					continue // the signer's and a browser's tokens do not change per session
				}
				form := w.form(p.group, true)
				form.Set("csrf", tok)
				if tok == "" {
					form.Del("csrf")
					form.Set("nocsrf", "1")
				}
				r := c.post(path, form)
				requests++
				if r.code != http.StatusForbidden {
					fail("%s POST %s with csrf %q: got %d, want 403", p.name, path, tok, r.code)
				}
			}
		}
	}

	// 4. Own identifiers: buyers first, then suppliers, then the signer, so
	// no principal's own changes alter what an earlier one may see. After
	// its POSTs, each principal's pages are checked again.
	// Within a buyer, owners go last: an owner's role changes would
	// otherwise make a viewer's later refusals vacuous.
	order := map[string]int{gA: 0, gB: 0, gSA: 2, gSB: 2, gSX: 2, gSt: 3, "": 4}
	rank := func(p principal) int {
		r := order[p.group]
		if p.name == "uAo" || p.name == "uBo" {
			r++
		}
		return r
	}
	people := append([]principal(nil), w.people...)
	sort.SliceStable(people, func(i, j int) bool { return rank(people[i]) < rank(people[j]) })
	for _, p := range people {
		for _, rt := range routes {
			if rt.Method != http.MethodPost || rt.Path == "/app/suppliers/import" {
				continue
			}
			for _, path := range w.fill(rt.Path) {
				if w.foreignIn(path, p.group) != "" {
					continue
				}
				r := w.as(p).post(path, w.form(p.group, true))
				requests++
				posts++
				check(p, rt, path, r, false)
			}
		}
		for _, rt := range routes {
			if rt.Method != http.MethodGet || rt.Who == Public {
				continue
			}
			for _, path := range w.fill(rt.Path) {
				if w.foreignIn(path, p.group) != "" {
					continue
				}
				r := w.as(p).get(path)
				requests++
				check(p, rt, path, r, false)
			}
		}
	}
	t.Logf("%d routes, %d principals, %d requests (%d GET, %d POST before the own-identifier pass)", len(routes), len(w.people), requests, gets, posts)
	if testing.Verbose() {
		fmt.Println("route matrix:", requests, "requests")
	}
}
