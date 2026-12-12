package convert

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// QuarantineKey is where an upload lands; PageKey and TextKey are a
// converted page's image and text in the converted bucket.
func QuarantineKey(supplier, artefact string) string { return "uploads/" + supplier + "/" + artefact }
func PageKey(artefact string, n int) string          { return fmt.Sprintf("pages/%s/%04d.png", artefact, n) }
func TextKey(artefact string, n int) string          { return fmt.Sprintf("pages/%s/%04d.txt", artefact, n) }

// StructuredKey is where a text or JSON upload is kept for the verifiers.
func StructuredKey(artefact string) string { return "structured/" + artefact }

// Report is the sandbox's report on one upload, sent to the application's
// results queue.
type Report struct {
	Artefact string `json:"artefact"`
	State    string `json:"state"` // converted, rejected, needs-pdf
	SHA256   string `json:"sha256"`
	Size     int64  `json:"size"`
	Type     string `json:"type"`
	Pages    int    `json:"pages"`
	Error    string `json:"error,omitempty"`
}

// Object is an upload named by the quarantine bucket's event.
type Object struct {
	Bucket, Key string
	Size        int64
	Supplier    string
	Artefact    string
}

var keyRE = regexp.MustCompile(`^uploads/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$`)

// ParseEvent reads an S3 event notification and returns the uploads it
// names. Keys outside uploads/<supplier>/<artefact> are ignored.
func ParseEvent(body []byte) ([]Object, error) {
	var ev struct {
		Records []struct {
			EventName string `json:"eventName"`
			S3        struct {
				Bucket struct {
					Name string `json:"name"`
				} `json:"bucket"`
				Object struct {
					Key  string `json:"key"`
					Size int64  `json:"size"`
				} `json:"object"`
			} `json:"s3"`
		} `json:"Records"`
	}
	if err := json.Unmarshal(body, &ev); err != nil {
		return nil, err
	}
	var out []Object
	for _, r := range ev.Records {
		if !strings.HasPrefix(r.EventName, "ObjectCreated:") {
			continue
		}
		k, err := url.QueryUnescape(r.S3.Object.Key)
		if err != nil {
			continue
		}
		m := keyRE.FindStringSubmatch(k)
		if m == nil {
			continue
		}
		out = append(out, Object{Bucket: r.S3.Bucket.Name, Key: k, Size: r.S3.Object.Size, Supplier: m[1], Artefact: m[2]})
	}
	return out, nil
}

// Service converts uploads as their events arrive.
type Service struct {
	Quarantine string // the only bucket it reads
	Get        func(ctx context.Context, bucket, key string) ([]byte, error)
	Put        func(ctx context.Context, key, contentType string, body []byte) error // the converted bucket
	Report     func(ctx context.Context, body string) error                          // the application's results queue
	Options    Options
}

// Handle converts one upload, writes its pages, and reports the outcome.
// An error means try again later (the message stays on the queue).
func (s *Service) Handle(ctx context.Context, o Object) error {
	if o.Bucket != s.Quarantine {
		return nil // not ours: never read another bucket on an event's say-so
	}
	res := Report{Artefact: o.Artefact}
	opts := s.Options.with()
	if o.Size > opts.MaxBytes {
		res.State, res.Size, res.Error = Rejected, o.Size, fmt.Sprintf("larger than %d MB", opts.MaxBytes>>20)
		return s.report(ctx, res)
	}
	data, err := s.Get(ctx, o.Bucket, o.Key)
	if err != nil {
		return fmt.Errorf("get %s: %w", o.Key, err)
	}
	r, err := Convert(ctx, data, opts)
	if err != nil {
		return err
	}
	res.State, res.SHA256, res.Size, res.Type, res.Error = r.State, r.SHA256, r.Size, r.Type, r.Error
	if r.State == Converted {
		for i, p := range r.Pages {
			if err := s.Put(ctx, PageKey(o.Artefact, i+1), "image/png", p.PNG); err != nil {
				return err
			}
			if err := s.Put(ctx, TextKey(o.Artefact, i+1), "text/plain; charset=utf-8", []byte(p.Text)); err != nil {
				return err
			}
		}
		res.Pages = len(r.Pages)
		if r.Structured != nil {
			if err := s.Put(ctx, StructuredKey(o.Artefact), r.Type+"; charset=utf-8", r.Structured); err != nil {
				return err
			}
		}
	}
	return s.report(ctx, res)
}

func (s *Service) report(ctx context.Context, r Report) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.Report(ctx, string(b))
}

// NetCheck tries to leave the sandbox: a name lookup, and connections to
// public addresses on HTTPS and DNS. It returns nil only if every attempt
// fails (U-03); the sandbox's acceptance check runs it as a one-off task.
func NetCheck(ctx context.Context, timeout time.Duration) error {
	var reached []string
	r := &net.Resolver{}
	lctx, cancel := context.WithTimeout(ctx, timeout)
	if addrs, err := r.LookupHost(lctx, "example.com"); err == nil && len(addrs) > 0 {
		reached = append(reached, "DNS lookup of example.com")
	}
	cancel()
	for _, a := range []string{"1.1.1.1:443", "8.8.8.8:53", "93.184.215.14:80", "[2606:4700:4700::1111]:443"} {
		d := net.Dialer{Timeout: timeout}
		c, err := d.DialContext(ctx, "tcp", a)
		if err == nil {
			c.Close()
			reached = append(reached, a)
		}
	}
	if len(reached) > 0 {
		return errors.New("the sandbox reached the network: " + strings.Join(reached, ", "))
	}
	return nil
}
