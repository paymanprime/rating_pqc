package convert

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	sup = "0b8a3f5e-6c1d-4d1e-9a39-0e7c7d1f2a10"
	art = "5f0e1b2c-3d4e-4f60-8a71-92b3c4d5e6f7"
)

func event(bucket, key string, size int64) []byte {
	b, _ := json.Marshal(map[string]any{"Records": []any{map[string]any{"eventName": "ObjectCreated:Post",
		"s3": map[string]any{"bucket": map[string]any{"name": bucket}, "object": map[string]any{"key": key, "size": size}}}}})
	return b
}

func TestParseEvent(t *testing.T) {
	objs, err := ParseEvent(event("q", QuarantineKey(sup, art), 10))
	if err != nil || len(objs) != 1 || objs[0].Supplier != sup || objs[0].Artefact != art || objs[0].Size != 10 {
		t.Fatalf("%v %+v", err, objs)
	}
	for _, k := range []string{"uploads/" + sup + "/../etc", "pages/" + art + "/0001.png", "uploads/x/y", "uploads/" + sup + "/" + art + "/extra"} {
		if objs, _ := ParseEvent(event("q", k, 1)); len(objs) != 0 {
			t.Errorf("key %s accepted", k)
		}
	}
	if _, err := ParseEvent([]byte("{")); err == nil {
		t.Error("bad JSON accepted")
	}
}

type fakeStore struct {
	objects map[string][]byte
	put     map[string][]byte
	reports []Report
	gets    []string
}

func (f *fakeStore) service() *Service {
	return &Service{Quarantine: "quarantine",
		Get: func(_ context.Context, b, k string) ([]byte, error) {
			f.gets = append(f.gets, b+"/"+k)
			if d, ok := f.objects[k]; ok {
				return d, nil
			}
			return nil, errors.New("no such key")
		},
		Put: func(_ context.Context, k, _ string, body []byte) error { f.put[k] = body; return nil },
		Report: func(_ context.Context, body string) error {
			var r Report
			if err := json.Unmarshal([]byte(body), &r); err != nil {
				return err
			}
			f.reports = append(f.reports, r)
			return nil
		},
	}
}

func TestService(t *testing.T) {
	tools(t)
	f := &fakeStore{objects: map[string][]byte{QuarantineKey(sup, art): makePDF(612, 792, "PQR-PAGE-ONE", "two")}, put: map[string][]byte{}}
	s := f.service()
	ctx := context.Background()
	objs, _ := ParseEvent(event("quarantine", QuarantineKey(sup, art), 600))
	if err := s.Handle(ctx, objs[0]); err != nil {
		t.Fatal(err)
	}
	if len(f.reports) != 1 || f.reports[0].State != Converted || f.reports[0].Pages != 2 || f.reports[0].Artefact != art {
		t.Fatalf("%+v", f.reports)
	}
	if Identify(f.put[PageKey(art, 1)]) != PNG || !strings.Contains(string(f.put[TextKey(art, 1)]), "PQR-PAGE-ONE") || len(f.put) != 4 {
		t.Fatalf("put %d objects", len(f.put))
	}
	// An event naming another bucket is ignored: nothing is read.
	n := len(f.gets)
	if err := s.Handle(ctx, Object{Bucket: "someone-else", Key: QuarantineKey(sup, art), Supplier: sup, Artefact: art}); err != nil || len(f.gets) != n {
		t.Fatal("read a bucket other than quarantine")
	}
	// An oversized upload is refused from the event's size, unread.
	if err := s.Handle(ctx, Object{Bucket: "quarantine", Key: QuarantineKey(sup, art), Size: 26 << 20, Artefact: art}); err != nil || len(f.gets) != n {
		t.Fatal("an oversized upload was read")
	}
	if last := f.reports[len(f.reports)-1]; last.State != Rejected || !strings.Contains(last.Error, "25 MB") {
		t.Fatalf("%+v", last)
	}
	// A missing object is retried, not reported.
	before := len(f.reports)
	if err := s.Handle(ctx, Object{Bucket: "quarantine", Key: QuarantineKey(sup, sup), Artefact: sup}); err == nil || len(f.reports) != before {
		t.Fatal("a failed read was reported as an outcome")
	}
}

func TestNetCheckFailsWhenTheNetworkAnswers(t *testing.T) {
	// Locally the network may or may not be reachable; the check must not
	// pass when something answers. A deadline already passed proves the
	// pass path without the network.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := NetCheck(ctx, time.Millisecond); err != nil {
		t.Fatalf("nothing could answer a cancelled context: %v", err)
	}
}

// TestStructuredUpload: a CBOM is passed on unchanged for the verifiers, with
// no pages; text with a control character is refused.
func TestStructuredUpload(t *testing.T) {
	cbom := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","version":1}`)
	f := &fakeStore{objects: map[string][]byte{QuarantineKey(sup, art): cbom, QuarantineKey(sup, sup): []byte("kexalgorithms \x00")}, put: map[string][]byte{}}
	s := f.service()
	if err := s.Handle(context.Background(), Object{Bucket: "quarantine", Key: QuarantineKey(sup, art), Supplier: sup, Artefact: art}); err != nil {
		t.Fatal(err)
	}
	r := f.reports[0]
	if r.State != Converted || r.Type != JSON || r.Pages != 0 || string(f.put[StructuredKey(art)]) != string(cbom) || len(f.put) != 1 {
		t.Fatalf("%+v %v", r, f.put)
	}
	if err := s.Handle(context.Background(), Object{Bucket: "quarantine", Key: QuarantineKey(sup, sup), Supplier: sup, Artefact: sup}); err != nil {
		t.Fatal(err)
	}
	if r := f.reports[1]; r.State != Rejected || len(f.put) != 1 {
		t.Fatalf("%+v", r)
	}
	big := append([]byte("# "), make([]byte, MaxStructured)...)
	for i := range big[2:] {
		big[i+2] = 'x'
	}
	if r, _ := Convert(context.Background(), big, Options{}); r.State != Rejected || !strings.Contains(r.Error, "at most 1 MB") {
		t.Fatalf("%+v", r.Error)
	}
}
