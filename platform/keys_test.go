package platform

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/tenancy"
)

func TestKeys(t *testing.T) {
	k, err := NewKey()
	if err != nil {
		t.Fatal(err)
	}
	id, ok := ParseKey(k.Token)
	if !ok || id != k.ID || !Matches(k.Token, k.Hash[:]) {
		t.Fatalf("a new key does not parse or match: %+v", k)
	}
	for _, bad := range []string{"", "pqd_", k.Token + "x", strings.Replace(k.Token, "pqd_", "pqr_", 1), "pqd_" + strings.Repeat("g", 24) + "_" + strings.Repeat("A", 43)} {
		if _, ok := ParseKey(bad); ok {
			t.Errorf("%q parsed", bad)
		}
	}
	if Matches(k.Token[:len(k.Token)-1]+"x", k.Hash[:]) {
		t.Error("a changed secret matched")
	}
	if id, ours := RequestID(" sync:1 "); id != "sync:1" || !ours {
		t.Errorf("a platform's key %q", id)
	}
	if id, ours := RequestID("has spaces in it"); ours || !strings.HasPrefix(id, "pqr-") {
		t.Errorf("an unusable key kept: %q", id)
	}
}

// TestRegistration: staff register a platform and its keys as the
// service; two live keys at most; a disabled platform's grants cover
// nothing; nobody else calls these functions.
func TestRegistration(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	svc := func(f func(*sql.Tx) error) error { return tenancy.Tx(ctx, w.app, tenancy.ServicePrincipal, f) }
	var id string
	if err := svc(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT pqr.platform_add('NewCo', 'Ratings for insurers', 'cus_NEW', 'staff')`).Scan(&id)
	}); err != nil {
		t.Fatal(err)
	}
	var keys []Key
	for i := 0; i < 3; i++ {
		k, _ := NewKey()
		err := svc(func(tx *sql.Tx) error {
			_, err := tx.Exec(`SELECT pqr.platform_key_add($1, $2, $3, 'staff')`, id, k.ID, k.Hash[:])
			return err
		})
		if i < 2 && err != nil {
			t.Fatal(err)
		}
		if i == 2 && err == nil {
			t.Error("a third live key was added")
		}
		keys = append(keys, k)
	}
	if err := svc(func(tx *sql.Tx) error {
		var ok bool
		if err := tx.QueryRow(`SELECT pqr.platform_key_revoke($1)`, keys[0].ID).Scan(&ok); err != nil || !ok {
			return err
		}
		_, err := tx.Exec(`SELECT pqr.platform_key_add($1, $2, $3, 'staff')`, id, keys[2].ID, keys[2].Hash[:])
		return err
	}); err != nil {
		t.Errorf("rotation: %v", err)
	}
	var revoked, live bool
	if err := svc(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT revoked, platform_ok FROM pqr.platform_key_lookup($1)`, keys[0].ID).Scan(&revoked, &live)
	}); err != nil || !revoked || !live {
		t.Errorf("lookup: %v %v %v", revoked, live, err)
	}
	owner := tenancy.Principal{Tenant: "7e000000-0000-4000-8000-000000000001", User: "c0000000-0000-4000-8000-000000000001", Role: tenancy.Owner}
	for _, q := range []string{`SELECT pqr.platform_add('Evil', '', '', 'x')`, `SELECT pqr.platform_disable('` + id + `')`,
		`SELECT * FROM pqr.platform_key_lookup('` + keys[1].ID + `')`, `SELECT * FROM pqr.platform_list()`} {
		err := tenancy.Tx(ctx, w.app, owner, func(tx *sql.Tx) error {
			var n int
			rs, err := tx.Query(q)
			if err != nil {
				return err
			}
			for rs.Next() {
				n++
			}
			rs.Close()
			if n > 0 && !strings.Contains(q, "platform_add") && !strings.Contains(q, "disable") {
				t.Errorf("a tenant's owner read %s", q)
			}
			return rs.Err()
		})
		if err == nil && (strings.Contains(q, "platform_add") || strings.Contains(q, "disable")) {
			t.Errorf("a tenant's owner ran %s", q)
		}
	}
	if err := svc(func(tx *sql.Tx) error {
		var ok bool
		return tx.QueryRow(`SELECT pqr.platform_disable($1)`, id).Scan(&ok)
	}); err != nil {
		t.Fatal(err)
	}
	if err := svc(func(tx *sql.Tx) error {
		return tx.QueryRow(`SELECT revoked, platform_ok FROM pqr.platform_key_lookup($1)`, keys[1].ID).Scan(&revoked, &live)
	}); err != nil || live {
		t.Errorf("a disabled platform's key still looks live: %v", err)
	}
}
