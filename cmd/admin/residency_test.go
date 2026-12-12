package main

import "testing"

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
