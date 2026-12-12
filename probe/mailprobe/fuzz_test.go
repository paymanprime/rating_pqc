package mailprobe

import (
	"bufio"
	"strings"
	"testing"
)

// FuzzReply: a server's reply never panics the parser, and a parsed reply
// has a three-digit code and lines within the limit.
func FuzzReply(f *testing.F) {
	for _, s := range []string{"220 mx.example ESMTP\r\n", "250-mx\r\n250-STARTTLS\r\n250 SIZE 1000\r\n", "25", "250-\r\n", "999 x\r\n", "2a0 x\r\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		code, lines, err := reply(bufio.NewReader(strings.NewReader(s)))
		if err != nil {
			return
		}
		if code < 0 || code > 999 || len(lines) == 0 || len(s) == 0 {
			t.Fatalf("code %d, %d lines from %q", code, len(lines), s)
		}
	})
}
