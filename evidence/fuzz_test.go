package evidence

import (
	"strings"
	"testing"

	"github.com/paymanprime/rating_pqc/discovery/normalise"
)

// FuzzParseImport: any upload is parsed or refused line by line, never a
// panic; every imported row has a lower-case domain, a tier from 1 to 4 and
// declared endpoints with sane ports.
func FuzzParseImport(f *testing.F) {
	f.Add([]byte(TemplateCSV))
	f.Add([]byte("\ufeffname,domain\nA,a.com\n"))
	f.Add([]byte("domain,tier,endpoints\nb.co.uk,9,x:99999/tls;;y:0\n"))
	reg := normalise.PSL
	f.Fuzz(func(t *testing.T, b []byte) {
		if len(b) > MaxImportBytes {
			return
		}
		rows, _, err := ParseImport(b, reg)
		if err != nil {
			return
		}
		for _, r := range rows {
			if r.Domain != strings.ToLower(r.Domain) || r.Domain == "" || r.Tier < 1 || r.Tier > 4 {
				t.Fatalf("row %+v", r)
			}
			for _, d := range r.Declared {
				if d.Port < 1 || d.Port > 65535 || d.Host == "" {
					t.Fatalf("declared %+v", d)
				}
			}
		}
	})
}

// FuzzParseSESEvent: only a bounce or complaint with a message id comes out.
func FuzzParseSESEvent(f *testing.F) {
	f.Add([]byte(`{"eventType":"Bounce","bounce":{"bounceType":"Permanent"},"mail":{"messageId":"m"}}`))
	f.Add([]byte(`{"Message":"{\"notificationType\":\"Complaint\",\"mail\":{\"messageId\":\"m\"}}"}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		e, ok := ParseSESEvent(b)
		if ok && (e.MessageID == "" || (e.Kind != "bounce" && e.Kind != "complaint")) {
			t.Fatalf("%+v", e)
		}
	})
}
