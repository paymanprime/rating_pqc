package denylistpub

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paymanprime/rating_pqc/internal/awsapi"
	"github.com/paymanprime/rating_pqc/probe/denylist"
	"github.com/paymanprime/rating_pqc/web/responder"
)

type memQueue struct {
	mu   sync.Mutex
	msgs []Message
	n    int
}

func (q *memQueue) Send(_ context.Context, b string) (string, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.n++
	q.msgs = append(q.msgs, Message{ID: fmt.Sprint(q.n), Receipt: fmt.Sprint("r", q.n), Body: b, SentAt: time.Now()})
	return fmt.Sprint(q.n), nil
}

// Receive hands out every message once per run (no visibility timeout needed in
// a single-threaded test).
func (q *memQueue) Receive(_ context.Context, max int) ([]Message, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []Message
	for _, m := range q.msgs {
		if !strings.HasPrefix(m.ID, "taken:") && len(out) < max {
			out = append(out, m)
		}
	}
	for i := range q.msgs {
		for _, o := range out {
			if q.msgs[i].ID == o.ID {
				q.msgs[i].ID = "taken:" + q.msgs[i].ID
			}
		}
	}
	return out, nil
}

func (q *memQueue) Delete(_ context.Context, receipt string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i, m := range q.msgs {
		if m.Receipt == receipt {
			q.msgs = append(q.msgs[:i], q.msgs[i+1:]...)
			return nil
		}
	}
	return errors.New("no such receipt")
}

func (q *memQueue) release() { // visibility timeout expired
	for i := range q.msgs {
		q.msgs[i].ID = strings.TrimPrefix(q.msgs[i].ID, "taken:")
	}
}

type memStore struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (s *memStore) Get(_ context.Context, k string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, ok := s.m[k]
	if !ok {
		return nil, fmt.Errorf("%w: %s", awsapi.ErrNotFound, k)
	}
	return b, nil
}
func (s *memStore) Put(_ context.Context, k, _ string, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.m[k] = b
	return nil
}
func (s *memStore) PutIfAbsent(_ context.Context, k, _ string, b []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.m[k]; ok {
		return awsapi.ErrExists
	}
	s.m[k] = b
	return nil
}
func (s *memStore) Delete(_ context.Context, k string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, k)
	return nil
}

type keySigner struct{ k *ecdsa.PrivateKey }

func (s keySigner) SignDigest(_ context.Context, d []byte) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, s.k, d)
}
func (s keySigner) PublicKey(context.Context) (*ecdsa.PublicKey, error) { return &s.k.PublicKey, nil }

// TestA13 follows an opt-out from the public form to a refusal by the probe
// guard: form, queue, publisher, signed list, probe host.
func TestA13OptOutPipeline(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	q, st := &memQueue{}, &memStore{m: map[string][]byte{}}
	pub := &Publisher{Q: q, S: st, Signer: keySigner{key}, KeyID: "alias/denylist-signing"}

	cfg, err := responder.LoadConfig("../../deploy/scanner/scanner.json")
	if err != nil {
		t.Fatal(err)
	}
	h := responder.NewServer(cfg, q, nil).HTTPS()
	submit := func(typ, scope string) {
		form := url.Values{"scope_type": {typ}, "scope": {scope}, "email": {"noc@example.net"}}
		r := httptest.NewRequest("POST", "https://"+cfg.ScannerZone+"/opt-out", strings.NewReader(form.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 200 {
			t.Fatalf("form %s %s: %d", typ, scope, w.Code)
		}
	}
	submit("domain", "test-optout.example.net")
	submit("prefix", "203.0.113.0/24")
	submit("prefix", "100.0.0.0/8") // too broad: held
	q.Send(context.Background(), "garbage")

	start := time.Now()
	res, err := pub.Publish(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Serial != 1 || len(res.Outcome.Applied) != 2 || len(res.Outcome.Held) != 1 || len(res.Outcome.Rejected) != 1 || len(q.msgs) != 0 {
		t.Fatalf("run %+v; %d messages left", res, len(q.msgs))
	}
	if time.Since(start) > 10*time.Minute {
		t.Fatal("signed list later than 10 minutes")
	}
	// The probe host fetches the signed object and refuses both scopes.
	g := denylist.NewGuard(&key.PublicKey)
	if err := g.Update(st.m[CurrentKey], time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := g.CheckName("www.test-optout.example.net", time.Now()); !errors.Is(err, denylist.ErrOptedOut) {
		t.Errorf("domain scope: %v", err)
	}
	if err := g.CheckAddr(netip.MustParseAddr("203.0.113.40"), time.Now()); !errors.Is(err, denylist.ErrOptedOut) {
		t.Errorf("prefix scope: %v", err)
	}
	if err := g.CheckAddr(netip.MustParseAddr("100.1.2.3"), time.Now()); err != nil {
		t.Errorf("held scope applied before review: %v", err)
	}
	// A person approves the held request; it applies as verified.
	var held string
	for ref := range res.Outcome.Held {
		held = ref
	}
	d, err := pub.Decide(context.Background(), held, true, "owner of the block confirmed by email", "M")
	if err != nil || d.Serial != 2 {
		t.Fatalf("decide: %v", err)
	}
	if err := g.Update(st.m[CurrentKey], time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := g.CheckAddr(netip.MustParseAddr("100.1.2.3"), time.Now()); !errors.Is(err, denylist.ErrOptedOut) {
		t.Errorf("approved scope: %v", err)
	}
	// An empty run still renews the list; a removal needs a reason.
	res, err = pub.Publish(context.Background())
	if err != nil || res.Serial != 3 {
		t.Fatalf("empty run: %v", err)
	}
	if _, err := pub.Remove(context.Background(), "domain", "test-optout.example.net", "", "M"); err == nil {
		t.Error("removal without reason")
	}
	if _, err := pub.Remove(context.Background(), "domain", "test-optout.example.net", "requester withdrew in writing", "M"); err != nil {
		t.Fatal(err)
	}
	var s denylist.Signed
	_ = json.Unmarshal(st.m[CurrentKey], &s)
	l, _ := denylist.Verify(s.List, s.Signature, &key.PublicKey)
	if l.Serial != 4 || len(l.Entries) != 2 {
		t.Fatalf("after removal: %+v", l)
	}
}

func TestLostRaceKeepsMessages(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	q, st := &memQueue{}, &memStore{m: map[string][]byte{}}
	pub := &Publisher{Q: q, S: st, Signer: keySigner{key}}
	if _, err := pub.Publish(context.Background()); err != nil {
		t.Fatal(err)
	}
	st.m[fmt.Sprintf(archiveFmt, 2)] = []byte("taken by another run")
	q.Send(context.Background(), `{"ref":"OPT-AAAAAAAAA1","scope_type":"host","scope":"a.example.com","email":"a@b.example"}`)
	if _, err := pub.Publish(context.Background()); !errors.Is(err, ErrLostRace) {
		t.Fatalf("want lost race, got %v", err)
	}
	if len(q.msgs) != 1 {
		t.Fatal("a losing run must leave its messages on the queue")
	}
	q.release()
	delete(st.m, fmt.Sprintf(archiveFmt, 2))
	if res, err := pub.Publish(context.Background()); err != nil || len(res.Outcome.Applied) != 1 {
		t.Fatalf("retry: %v", err)
	}
}

func TestRefusesUnverifiableCurrentList(t *testing.T) {
	key, other := mustKey(), mustKey()
	st := &memStore{m: map[string][]byte{}}
	l := &denylist.List{Serial: 9, IssuedAt: time.Now()}
	s, _ := denylist.Sign(context.Background(), l, keySigner{other}, "")
	b, _ := json.Marshal(s)
	st.m[CurrentKey] = b
	pub := &Publisher{Q: &memQueue{}, S: st, Signer: keySigner{key}}
	if _, err := pub.Publish(context.Background()); err == nil || !strings.Contains(err.Error(), "does not verify") {
		t.Fatalf("got %v", err)
	}
}

func mustKey() *ecdsa.PrivateKey {
	k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	return k
}
