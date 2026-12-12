package app

import (
	"database/sql"
	"strings"
	"testing"
	"time"
)

// The list's order (U-14): by class, then priority, highest first, then by
// name, so equal rows never swap between page loads; any column may be
// chosen, and name still breaks ties.
func TestSortTriage(t *testing.T) {
	rows := func() []triageRow {
		return []triageRow{
			{Name: "delta", Class: "T2", Priority: 0.4, Score: 50, Tier: 2},
			{Name: "Alpha", Class: "T1", Priority: 0.2, Score: 30, Tier: 1, Observed: sql.NullTime{Time: time.Unix(100, 0), Valid: true}},
			{Name: "bravo", Class: "T1", Priority: 0.9, Score: 30, Tier: 1},
			{Name: "charlie", Class: "T0", Priority: 0.1, Score: 70, Tier: 3},
			{Name: "echo", Class: "T2", Priority: 0.4, Score: 10, Tier: 1},
		}
	}
	names := func(rs []triageRow) string {
		var n []string
		for _, r := range rs {
			n = append(n, r.Name)
		}
		return strings.Join(n, " ")
	}
	for _, c := range []struct {
		by   string
		desc bool
		want string
	}{
		{"", false, "charlie bravo Alpha delta echo"},
		{"score", false, "echo Alpha bravo delta charlie"},
		{"score", true, "charlie delta Alpha bravo echo"},
		{"name", false, "Alpha bravo charlie delta echo"},
		{"tier", false, "Alpha bravo echo delta charlie"},
		{"observed", false, "bravo charlie delta echo Alpha"},
	} {
		rs := rows()
		SortTriage(rs, c.by, c.desc)
		if got := names(rs); got != c.want {
			t.Errorf("sort %q desc %v: %s, want %s", c.by, c.desc, got, c.want)
		}
	}
}
