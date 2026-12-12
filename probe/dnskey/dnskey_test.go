package dnskey

import (
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// server answers one TCP query with a DNSKEY set using name compression.
func server(t *testing.T, ad bool, algs ...byte) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		var lb [2]byte
		io.ReadFull(c, lb[:])
		q := make([]byte, binary.BigEndian.Uint16(lb[:]))
		io.ReadFull(c, q)
		qEnd := 12
		for q[qEnd] != 0 {
			qEnd += int(q[qEnd]) + 1
		}
		qEnd += 5
		m := append([]byte{}, q[:2]...)
		flags := byte(0x80)
		if ad {
			flags |= 0x20
		}
		m = append(m, 0x81, flags, 0, 1, 0, byte(len(algs)), 0, 0, 0, 0)
		m = append(m, q[12:qEnd]...)
		for i, a := range algs {
			m = append(m, 0xC0, 12, 0, 48, 0, 1, 0, 0, 0x0E, 0x10) // name pointer to the question, DNSKEY IN, TTL 3600
			key := make([]byte, 64)
			fl := uint16(256)
			if i == 0 {
				fl = 257
			}
			rd := binary.BigEndian.AppendUint16(nil, fl)
			rd = append(rd, 3, a)
			rd = append(rd, key...)
			m = binary.BigEndian.AppendUint16(m, uint16(len(rd)))
			m = append(m, rd...)
		}
		c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(m))), m...))
	}()
	return l.Addr().String()
}

func TestLookup(t *testing.T) {
	r, err := Lookup(server(t, true, 8, 13), "example.com", 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Validated || len(r.Keys) != 2 || r.Keys[0].Algorithm != 8 || r.Keys[0].Flags != 257 || r.Keys[1].Algorithm != 13 {
		t.Fatalf("%+v", r)
	}
	r, err = Lookup(server(t, false, 14), "example.org.", 3*time.Second)
	if err != nil || r.Validated || r.Keys[0].Algorithm != 14 {
		t.Fatalf("%+v %v", r, err)
	}
}

func FuzzParse(f *testing.F) {
	q, id, _ := Query("example.com")
	f.Add(q, id)
	f.Fuzz(func(t *testing.T, m []byte, id uint16) {
		Parse(m, id) // must not panic or loop
	})
}
