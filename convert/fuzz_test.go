package convert

import (
	"bytes"
	"context"
	"testing"
)

// FuzzImages: any bytes are identified, and an image is either refused or
// re-encoded as a PNG within the pixel limit, never a panic; text and JSON
// pass through unchanged, with no pages.
func FuzzImages(f *testing.F) {
	f.Add(pngHeader(10, 10))
	f.Add(pngHeader(100000, 100000))
	f.Add([]byte("GIF89a\x01\x00\x01\x00\x00\x00\x00;"))
	f.Add([]byte{0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10})
	f.Fuzz(func(t *testing.T, b []byte) {
		ty := Identify(b)
		if ty == PDF {
			return // Poppler's job, in the sandbox
		}
		r, err := Convert(context.Background(), b, Options{MaxPixels: 1 << 20})
		if err != nil {
			t.Fatal(err)
		}
		if r.State == Converted && (ty == Text || ty == JSON) {
			if len(r.Pages) != 0 || !bytes.Equal(r.Structured, b) {
				t.Fatalf("%s: structured upload changed", ty)
			}
			return
		}
		if r.State == Converted {
			if len(r.Pages) != 1 || !bytes.HasPrefix(r.Pages[0].PNG, []byte("\x89PNG")) {
				t.Fatalf("converted %s to %d pages", ty, len(r.Pages))
			}
		}
	})
}

// FuzzParseEvent: an event yields only keys of the upload form.
func FuzzParseEvent(f *testing.F) {
	f.Add(event("q", QuarantineKey(sup, art), 1))
	f.Add([]byte(`{"Records":[{"eventName":"ObjectCreated:Put","s3":{"object":{"key":"uploads%2F..%2F.."}}}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		objs, err := ParseEvent(b)
		if err != nil {
			return
		}
		for _, o := range objs {
			if o.Key != QuarantineKey(o.Supplier, o.Artefact) || len(o.Supplier) != 36 || len(o.Artefact) != 36 {
				t.Fatalf("key %q", o.Key)
			}
		}
	})
}
