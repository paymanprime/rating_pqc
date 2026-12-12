package apiauth

import (
	"strings"
	"testing"
	"time"
)

func TestKeys(t *testing.T) {
	now := time.Date(2027, 2, 22, 9, 0, 0, 0, time.UTC)
	tok, k, err := NewKey("us", "tenantA", []string{"read"}, 90*24*time.Hour, now)
	if err != nil || !strings.HasPrefix(tok, "pqr_") || strings.Contains(tok, string(k.Hash[:])) {
		t.Fatal("bad token")
	}
	store := map[string]Key{k.ID: k}
	look := func(id string) (Key, bool) { v, ok := store[id]; return v, ok }
	if _, err := Authorize(tok, "read", now, look); err != nil {
		t.Errorf("valid key refused: %v", err)
	}
	if _, err := Authorize(tok, "write", now, look); err == nil {
		t.Error("read key used to write")
	}
	if _, err := Authorize(tok, "read", now.Add(91*24*time.Hour), look); err != ErrKey {
		t.Error("expired key accepted")
	}
	for i := 0; i < 10000; i++ { // W-10; base64url secrets often contain "_": every one must parse
		tk, kk, _ := NewKey("eu", "t", []string{"read"}, time.Hour, now)
		if _, err := Authorize(tk, "read", now, func(string) (Key, bool) { return kk, true }); err != nil {
			t.Fatalf("token %d refused: %v", i, err)
		}
	}
	bad := tok[:len(tok)-2] + "AA"
	if _, err := Authorize(bad, "read", now, look); err != ErrKey {
		t.Error("altered secret accepted")
	}
	k.Revoked = true
	store[k.ID] = k
	if _, err := Authorize(tok, "read", now, look); err != ErrKey {
		t.Error("revoked key accepted")
	}
}

func TestWebhooks(t *testing.T) {
	now := time.Date(2027, 3, 15, 0, 5, 0, 0, time.UTC)
	old, cur := []byte("old-secret"), []byte("new-secret")
	body := []byte(`{"type":"triage.changed","supplier":"s1","from":"T3","to":"T0"}`)
	h := Sign([][]byte{cur, old}, "dlv_1", body, now) // during rotation, both
	rp := &Replay{}
	if err := Verify(old, h, body, now.Add(time.Minute), rp); err != nil {
		t.Errorf("receiver on the old secret refused: %v", err)
	}
	if err := Verify(cur, h, body, now.Add(time.Minute), &Replay{}); err != nil {
		t.Errorf("receiver on the new secret refused: %v", err)
	}
	if err := Verify(old, h, body, now.Add(2*time.Minute), rp); err == nil {
		t.Error("replay accepted")
	}
	if err := Verify(cur, h, body, now.Add(Tolerance+time.Second), nil); err == nil {
		t.Error("late delivery accepted")
	}
	if err := Verify(cur, h, append(body, ' '), now, nil); err == nil {
		t.Error("altered body accepted")
	}
	if err := Verify(cur, strings.Replace(h, "dlv_1", "dlv_2", 1), body, now, nil); err == nil {
		t.Error("altered delivery id accepted")
	}
	// Moving bytes between the ID and the body keeps the signed string
	// t.id.body the same; the ID rule must refuse it.
	b2 := []byte(`x.` + string(body))
	h2 := Sign([][]byte{cur}, "dlv_3", b2, now)
	shifted := strings.Replace(h2, "id=dlv_3", "id=dlv_3.x", 1)
	if err := Verify(cur, shifted, body, now, nil); err == nil {
		t.Error("bytes moved from the body into the delivery id accepted")
	}
}
