package tenants

import (
	"bytes"
	"context"
	"regexp"
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/store/storetest"
)

func TestTenantCommands(t *testing.T) {
	db := storetest.New(t)
	ctx := context.Background()
	var out bytes.Buffer
	if err := Run(ctx, db, []string{"create", "-name", "Gamma Bank", "-owner", "CISO@gamma.example"}, &out); err == nil {
		t.Fatal("a change without -by and -reason was accepted")
	}
	if err := Run(ctx, db, []string{"create", "-name", "Gamma Bank", "-owner", "CISO@gamma.example", "-profile", "no-such", "-by", "M", "-reason", "pilot"}, &out); err == nil {
		t.Fatal("an unknown profile was accepted")
	}
	out.Reset()
	if err := Run(ctx, db, []string{"create", "-name", "Gamma Bank", "-owner", "CISO@gamma.example", "-by", "M", "-reason", "pilot"}, &out); err != nil {
		t.Fatal(err)
	}
	id := strings.Fields(out.String())[0]
	if err := Run(ctx, db, []string{"flag", "-tenant", id, "-flag", "import", "-on", "-by", "M", "-reason", "pilot start"}, &out); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, db, []string{"flag", "-tenant", id, "-flag", "teleport", "-on", "-by", "M", "-reason", "x"}, &out); err == nil {
		t.Fatal("an unknown flag was accepted")
	}
	if err := Run(ctx, db, []string{"flag", "-tenant", "00000000-0000-4000-8000-000000000000", "-flag", "import", "-on", "-by", "M", "-reason", "x"}, &out); err == nil {
		t.Fatal("a flag for no tenant was accepted")
	}
	if err := Run(ctx, db, []string{"owner", "-tenant", id, "-email", "cto@gamma.example", "-by", "M", "-reason", "second owner"}, &out); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, db, []string{"sso", "-tenant", id, "-connection", "conn_01GAMMA", "-organization", "org_01GAMMA", "-groups",
		`{"Security": "owner", "Everyone": "viewer"}`, "-by", "M", "-reason", "SSO go-live"}, &out); err != nil {
		t.Fatal(err)
	}
	if err := Run(ctx, db, []string{"sso", "-tenant", id, "-connection", "conn_01GAMMA", "-organization", "org_01GAMMA", "-groups",
		`{"Security": "root"}`, "-by", "M", "-reason", "x"}, &out); err == nil {
		t.Error("a group mapped to an unknown role")
	}
	var role string
	_ = db.QueryRow(`SELECT role_groups->>'Security' FROM pqr.sso_connection WHERE id = 'conn_01GAMMA' AND tenant_id = $1`, id).Scan(&role)
	if role != "owner" {
		t.Errorf("connection: %q", role)
	}
	out.Reset()
	if err := Run(ctx, db, []string{"list"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "Gamma Bank") || !strings.Contains(out.String(), "import ") && !strings.Contains(out.String(), "import\t") {
		t.Fatalf("list:\n%s", out.String())
	}
	var owners, audits int
	_ = db.QueryRow(`SELECT count(*) FROM pqr.app_user WHERE tenant_id = $1 AND role = 'owner'`, id).Scan(&owners)
	_ = db.QueryRow(`SELECT count(*) FROM pqr.audit_log WHERE tenant_id = $1 AND actor = 'admin:M'`, id).Scan(&audits)
	if owners != 2 || audits != 4 {
		t.Fatalf("%d owners and %d audit rows, want 2 and 4", owners, audits)
	}
	var bad *int64
	if err := db.QueryRow(`SELECT pqr.audit_verify()`).Scan(&bad); err != nil || bad != nil {
		t.Fatalf("audit chain: %v %v", err, bad)
	}
}

// TestFlagsMatchTheDatabase: the command offers exactly the tenant flags the
// database allows, so a flag a stage adds can be turned on from the tool.
func TestFlagsMatchTheDatabase(t *testing.T) {
	db := storetest.New(t)
	var def string
	if err := db.QueryRow(`SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'tenant_flag_flag'`).Scan(&def); err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, m := range regexp.MustCompile(`'([a-z0-9_]+)'`).FindAllStringSubmatch(def, -1) {
		allowed[m[1]] = true
	}
	for _, f := range Flags {
		if !allowed[f] {
			t.Errorf("the command offers %q, which the database refuses", f)
		}
		delete(allowed, f)
	}
	for f := range allowed {
		t.Errorf("the database allows %q, which the command does not offer", f)
	}
}
