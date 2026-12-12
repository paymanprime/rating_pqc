package auditlog

import (
	"strings"
	"testing"
)

// FuzzParse: a SIEM export can contain anything; Parse and Verify must
// return an error, never panic.
func FuzzParse(f *testing.F) {
	for _, r := range chain(3) {
		f.Add([]byte(line(r)))
	}
	f.Add([]byte(`{"class_uid":6003,"unmapped":{"pqr_audit":{"v":"pqr-audit/1","seq":1,"at":"x"}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		Parse(b)
		ParseCheckpointMessage(b)
		Verify(strings.NewReader(string(b)), tenant, Anchor{0, Genesis}, nil, func(string, string, []byte, []byte) bool { return false })
	})
}
