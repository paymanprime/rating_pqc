package ratings

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/internal/jobq"
	"github.com/paymanprime/rating_pqc/profileadmin"
	"github.com/paymanprime/rating_pqc/score"
	"github.com/paymanprime/rating_pqc/tenancy"
)

// strictBody is the plan's strict bank profile: every classical group 0.05,
// the hybrids 1, the floor 0.3 (Table "Nine test profiles").
func strictBody(t *testing.T) []byte {
	p, err := score.LookupProfile("cnsa-aligned")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	c, _ := score.LoadProfile(b)
	for _, g := range []string{"X25519", "P-256", "P-384", "P-521", "x448", "ffdhe2048", "ffdhe3072", "ffdhe4096", "ffdhe6144", "ffdhe8192"} {
		c.TLS[g] = 0.05
	}
	c.TLS["X25519MLKEM768"], c.TLS["SecP256r1MLKEM768"] = 1, 1
	c.PQFloor = 0.3
	out, _ := json.Marshal(c)
	return out
}

// TestCustomProfiles (X-01, T-1): a profile is saved and checked, previewed
// on the tenant's own portfolio, approved only by a second owner, and then
// rates the tenant's suppliers; its ratings recompute bit for bit, also
// after a later version retires it; no other tenant can see or use it.
func TestCustomProfiles(t *testing.T) {
	su, app, d, _ := setup(t)
	ctx := context.Background()
	var o1, o2 string
	if err := su.QueryRow(`SELECT id::text FROM pqr.app_user WHERE email = 'owner@alpha.example'`).Scan(&o1); err != nil {
		t.Fatal(err)
	}
	if err := su.QueryRow(`INSERT INTO pqr.app_user (email, tenant_id, role) VALUES ('second@alpha.example', $1, 'owner') RETURNING id::text`, tA).Scan(&o2); err != nil {
		t.Fatal(err)
	}
	owner := func(u string) tenancy.Principal {
		return tenancy.Principal{Tenant: tA, User: u, Role: tenancy.Owner, Actor: "user:" + u}
	}
	before := rate(t, d, tA)
	if !strings.HasPrefix(before.Rating.Profile, "cnsa-aligned@") {
		t.Fatalf("profile before: %s", before.Rating.Profile)
	}

	save := func(p tenancy.Principal, short string, body []byte, ack bool) *profileadmin.Saved {
		t.Helper()
		var s *profileadmin.Saved
		if err := tenancy.Tx(ctx, app, p, func(tx *sql.Tx) error {
			var err error
			s, err = profileadmin.Save(ctx, tx, p, profileadmin.Draft{Short: short, Base: "cnsa-aligned", Body: body, Ack: ack}, score.Method11())
			return err
		}); err != nil {
			t.Fatal(err)
		}
		return s
	}
	approve := func(p tenancy.Principal, id string) (string, error) {
		var label string
		err := tenancy.Tx(ctx, app, p, func(tx *sql.Tx) error {
			var err error
			label, err = profileadmin.Approve(ctx, tx, p, id, RescoreTenant)
			return err
		})
		return label, err
	}
	pj := &profileadmin.Jobs{DB: app, Method: d.MethodAt}
	q := &jobq.Queue{DB: app, Worker: "t"}
	pj.Register(q)
	d.Register(q)
	drain := func() {
		t.Helper()
		for {
			ran, err := q.RunOne(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if !ran {
				return
			}
		}
	}

	// A faulty profile: X25519 above its hybrid. A draft; it cannot be approved.
	bad := strictBody(t)
	var m map[string]any
	_ = json.Unmarshal(bad, &m)
	m["tls"].(map[string]any)["X25519"] = 0.9
	m["tls"].(map[string]any)["X25519MLKEM768"] = 0.5
	bad, _ = json.Marshal(m)
	b := save(owner(o1), "faulty", bad, true)
	if b.State != "draft" || profileadmin.Ready(b.Problems) {
		t.Fatalf("faulty profile: %+v", b)
	}
	if _, err := approve(owner(o2), b.ID); !errors.Is(err, profileadmin.ErrNotApprovable) {
		t.Errorf("a draft was approved: %v", err)
	}

	// The strict profile: ready, previewed, approved by the second owner.
	s := save(owner(o1), "strict", strictBody(t), false)
	if s.State != "ready" || s.Version != "1.0.0" || s.Name != "custom/"+tA+"/strict" {
		t.Fatalf("strict profile: %+v", s)
	}
	if _, err := approve(owner(o2), s.ID); !errors.Is(err, profileadmin.ErrNotApprovable) || !strings.Contains(err.Error(), "preview") {
		t.Errorf("approved before its preview: %v", err)
	}
	drain()
	var preview []byte
	if err := su.QueryRow(`SELECT preview FROM pqr.custom_profile WHERE id = $1`, s.ID).Scan(&preview); err != nil || len(preview) == 0 {
		t.Fatalf("no preview: %v", err)
	}
	var pv profileadmin.Preview
	_ = json.Unmarshal(preview, &pv)
	if pv.Suppliers != 1 || len(pv.Movers) != 1 || pv.Movers[0].Name != "Payroll" {
		t.Errorf("preview: %+v", pv)
	}
	if _, err := approve(owner(o1), s.ID); !errors.Is(err, profileadmin.ErrNotApprovable) || !strings.Contains(err.Error(), "second owner") {
		t.Errorf("the author approved: %v", err)
	}
	label, err := approve(owner(o2), s.ID)
	if err != nil || label != s.Name+"@1.0.0" {
		t.Fatalf("approval: %q %v", label, err)
	}
	var prof string
	_ = su.QueryRow(`SELECT profile FROM pqr.tenant WHERE id = $1`, tA).Scan(&prof)
	if prof != s.Name {
		t.Fatalf("tenant profile %s", prof)
	}
	drain() // the tenant's re-score
	var ratingID, rated, hash string
	if err := su.QueryRow(`SELECT id::text, profile, profile_hash FROM pqr.rating WHERE tenant_id = $1 ORDER BY computed_at DESC LIMIT 1`, tA).
		Scan(&ratingID, &rated, &hash); err != nil {
		t.Fatal(err)
	}
	if rated != s.Name+"@1.0.0" {
		t.Fatalf("the re-score used %s", rated)
	}
	stored, again, err := Recompute(ctx, su, ratingID)
	if err != nil || stored != again {
		t.Fatalf("recompute: %s vs %s, %v", stored, again, err)
	}
	var auditN int
	_ = su.QueryRow(`SELECT count(*) FROM pqr.audit_log WHERE tenant_id = $1 AND action = 'profile.approve' AND detail LIKE '%tau%'`, tA).Scan(&auditN)
	if auditN != 1 {
		t.Errorf("approval audit entries: %d", auditN)
	}

	// A second version retires the first; the first's ratings still recompute.
	v2 := strictBody(t)
	_ = json.Unmarshal(v2, &m)
	m["pq_supported_floor"] = 0.2
	v2, _ = json.Marshal(m)
	s2 := save(owner(o2), "strict", v2, false)
	if s2.Version != "1.1.0" || s2.ID == s.ID || s2.State != "ready" {
		t.Fatalf("second version: %+v", s2)
	}
	drain()
	if _, err := approve(owner(o1), s2.ID); err != nil {
		t.Fatal(err)
	}
	var st string
	_ = su.QueryRow(`SELECT state FROM pqr.custom_profile WHERE id = $1`, s.ID).Scan(&st)
	if st != "retired" {
		t.Errorf("version 1.0.0 is %s", st)
	}
	if stored, again, err := Recompute(ctx, su, ratingID); err != nil || stored != again {
		t.Errorf("recompute under the retired version: %v", err)
	}
	// An active version's body does not change, even for the table's owner.
	if _, err := su.Exec(`UPDATE pqr.custom_profile SET body = '{}', hash = repeat('0', 64) WHERE id = $1`, s2.ID); err == nil {
		t.Error("an active version's body changed")
	}

	// Beta sees none of Alpha's profiles, and cannot use one.
	var n int
	_ = tenancy.Tx(ctx, app, tenancy.ForTenant(tB), func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT count(*) FROM pqr.custom_profile`).Scan(&n)
	})
	if n != 0 {
		t.Errorf("Beta sees %d of Alpha's profiles", n)
	}
	if _, err := su.Exec(`UPDATE pqr.tenant SET profile = $2 WHERE id = $1`, tB, s.Name); err == nil {
		t.Error("Beta's profile was set to Alpha's custom profile")
	}
	var bProf string
	_ = su.QueryRow(`SELECT profile FROM pqr.tenant WHERE id = $1`, tB).Scan(&bProf)
	if profileadmin.IsCustom(bProf) {
		t.Errorf("Beta's profile: %s", bProf)
	}
}
