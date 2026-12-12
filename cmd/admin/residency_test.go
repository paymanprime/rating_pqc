package main

import (
	"context"
	"strings"
	"testing"
)

func TestReplicationConnInfo(t *testing.T) {
	got, err := replicationConnInfo("pqr.abc.us-east-1.rds.amazonaws.com", "Secret40Chars")
	want := "host=pqr.abc.us-east-1.rds.amazonaws.com port=5432 dbname=pqr user=pqr_replication password=Secret40Chars sslmode=require"
	if err != nil || got != want {
		t.Fatalf("%q %v", got, err)
	}
	for _, bad := range [][2]string{{"h", "pw with space"}, {"h", "pw'quote"}, {"h", `pw\x`}, {"", "pw"}, {"h", ""}, {"h host=evil", "pw"}} {
		if _, err := replicationConnInfo(bad[0], bad[1]); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

// TestMoveArgs: without -to-secret the arguments pass through; a connection
// string is never built from a host or password a quote could break.
func TestMoveArgs(t *testing.T) {
	in := []string{"move", "copy", "-tenant", "T", "-to", "host=x", "-by", "A"}
	got, err := moveArgs(context.Background(), in)
	if err != nil || strings.Join(got, " ") != strings.Join(in, " ") {
		t.Errorf("%q %v", got, err)
	}
	if got, _ := moveArgs(context.Background(), []string{"list"}); len(got) != 1 {
		t.Errorf("%q", got)
	}
	if s, err := masterConnInfo("db.eu.example", "pqr_admin", "pw"); err != nil || s != "host=db.eu.example port=5432 dbname=pqr user=pqr_admin password=pw sslmode=require" {
		t.Errorf("%q %v", s, err)
	}
	for _, c := range [][3]string{{"", "u", "p"}, {"h", "u", "p w"}, {"h", "u'", "p"}, {"h", "u", `p\`}} {
		if _, err := masterConnInfo(c[0], c[1], c[2]); err == nil {
			t.Errorf("%q accepted", c)
		}
	}
}
