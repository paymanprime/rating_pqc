package tlsconfig

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"testing"
)

func defaultClient() *tls.Config {
	return &tls.Config{ServerName: "golden.test", InsecureSkipVerify: true} // #nosec G402 -- test capture
}

// buildHello assembles a ClientHello handshake message with the given extensions.
func buildHello(exts []byte) []byte {
	var body bytes.Buffer
	body.Write([]byte{3, 3})
	body.Write(make([]byte, 32))
	body.WriteByte(0)                    // session id
	body.Write([]byte{0, 2, 0x13, 0x01}) // one cipher suite
	body.Write([]byte{1, 0})             // null compression
	_ = binary.Write(&body, binary.BigEndian, uint16(len(exts)))
	body.Write(exts)
	msg := []byte{1, byte(body.Len() >> 16), byte(body.Len() >> 8), byte(body.Len())}
	return append(msg, body.Bytes()...)
}

func ext(typ uint16, data []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func TestParseClientHelloMessage(t *testing.T) {
	groups := []byte{0, 6, 0x11, 0xEC, 0x00, 0x1D, 0x00, 0x17}
	shares := []byte{0, 10, 0x11, 0xEC, 0, 2, 0xAA, 0xBB, 0x00, 0x1D, 0, 0}
	versions := []byte{4, 3, 4, 3, 3}
	sni := []byte{0, 8, 0, 0, 5, 'a', '.', 'b', 'c', 'd'}
	msg := buildHello(append(append(append(ext(10, groups), ext(51, shares)...), ext(43, versions)...), ext(0, sni)...))
	h, err := ParseClientHelloMessage(msg)
	if err != nil {
		t.Fatal(err)
	}
	if got := hexList(h.SupportedGroups); len(got) != 3 || got[0] != "11EC" || got[2] != "0017" {
		t.Errorf("groups %v", got)
	}
	if got := hexList(h.KeyShares); len(got) != 2 || got[0] != "11EC" || got[1] != "001D" {
		t.Errorf("shares %v", got)
	}
	if h.ServerName != "a.bcd" || len(h.Versions) != 2 {
		t.Errorf("sni %q versions %v", h.ServerName, h.Versions)
	}
	// Every truncation must be an error, never a panic or a partial success.
	for i := 0; i < len(msg); i++ {
		if _, err := ParseClientHelloMessage(msg[:i]); err == nil {
			t.Fatalf("truncation at %d accepted", i)
		}
	}
	if _, err := ParseClientHelloMessage(buildHello(append(ext(10, groups), ext(10, groups)...))); err == nil {
		t.Error("duplicate extension accepted")
	}
}

func TestReadClientHelloAcrossRecords(t *testing.T) {
	msg := buildHello(ext(10, []byte{0, 2, 0x11, 0xEC}))
	var stream bytes.Buffer
	for i := 0; i < len(msg); i += 7 { // split the message into many small records
		end := min(i+7, len(msg))
		stream.Write([]byte{22, 3, 1, 0, byte(end - i)})
		stream.Write(msg[i:end])
	}
	got, err := ReadClientHello(&stream)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("reassembly: %v", err)
	}
}

// TestCaptureRealClient checks the harness end to end against the running Go
// release: a pinned probe's hello carries exactly the groups it was given.
func TestCaptureRealClient(t *testing.T) {
	h, err := Capture(context.Background(), P1c.ClientConfig("capture.test"))
	if err != nil {
		t.Fatal(err)
	}
	if h.ServerName != "capture.test" || len(h.SupportedGroups) != 3 || len(h.KeyShares) == 0 {
		t.Fatalf("unexpected hello %+v", h)
	}
	if !Supported(X25519MLKEM768) || !Supported(X25519) {
		t.Fatal("X25519MLKEM768 and X25519 must be supported on every toolchain we build with")
	}
}

func FuzzParseClientHello(f *testing.F) {
	f.Add(buildHello(ext(10, []byte{0, 2, 0x11, 0xEC})))
	f.Add(buildHello(ext(51, []byte{0, 6, 0x11, 0xEC, 0, 2, 1, 2})))
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = ParseClientHelloMessage(b)
		_, _ = ReadClientHello(bytes.NewReader(b))
	})
}
