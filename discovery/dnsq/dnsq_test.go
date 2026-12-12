package dnsq

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func encName(n string) []byte {
	var b []byte
	for _, l := range strings.Split(n, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}
	return append(b, 0)
}

type rr struct {
	name  string
	typ   uint16
	rdata []byte
}

// answer builds a response to q with the given records and rcode.
func answer(q []byte, rcode byte, tc bool, rrs []rr) []byte {
	qEnd := 12
	for q[qEnd] != 0 {
		qEnd += int(q[qEnd]) + 1
	}
	qEnd += 5
	b := append([]byte{}, q[:12]...)
	b[2] = 0x81
	if tc {
		b[2] |= 0x02
	}
	b[3] = 0x80 | rcode
	binary.BigEndian.PutUint16(b[6:], uint16(len(rrs)))
	binary.BigEndian.PutUint16(b[10:], 0)
	b = append(b, q[12:qEnd]...)
	for _, r := range rrs {
		if r.name == "@q" {
			b = append(b, 0xC0, 12) // compressed pointer to the question name
		} else {
			b = append(b, encName(r.name)...)
		}
		b = binary.BigEndian.AppendUint16(b, r.typ)
		b = binary.BigEndian.AppendUint16(b, 1)
		b = append(b, 0, 0, 0, 60)
		b = binary.BigEndian.AppendUint16(b, uint16(len(r.rdata)))
		b = append(b, r.rdata...)
	}
	return b
}

func qname(q []byte) (string, uint16) {
	n, off, _ := readName(q, 12)
	return n, binary.BigEndian.Uint16(q[off:])
}

// zone answers like a recursive resolver would.
func zone(q []byte, tcp bool) []byte {
	name, qt := qname(q)
	a4 := netip.MustParseAddr("192.0.2.1").As4()
	a6 := netip.MustParseAddr("2001:db8::1").As16()
	switch name {
	case "www.example.com":
		rrs := []rr{{"@q", TypeCNAME, encName("www.example.com.edgekey.net")}, {"www.example.com.edgekey.net", TypeCNAME, encName("e1.a.akamaiedge.net")}}
		if qt == TypeA {
			rrs = append(rrs, rr{"e1.a.akamaiedge.net", TypeA, a4[:]})
		} else {
			rrs = append(rrs, rr{"e1.a.akamaiedge.net", TypeAAAA, a6[:]})
		}
		return answer(q, 0, false, rrs)
	case "nx.example.com":
		return answer(q, 3, false, nil)
	case "fail.example.com":
		return answer(q, 2, false, nil)
	case "big.example.com":
		if !tcp {
			return answer(q, 0, true, nil)
		}
		var rrs []rr
		if qt == TypeA {
			for i := 0; i < 40; i++ {
				rrs = append(rrs, rr{"@q", TypeA, []byte{198, 51, 100, byte(i)}})
			}
		}
		return answer(q, 0, false, rrs)
	}
	return answer(q, 0, false, nil)
}

func server(t *testing.T) string {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(zone(buf[:n], false), from)
		}
	}()
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			var l [2]byte
			if _, err := io.ReadFull(c, l[:]); err == nil {
				q := make([]byte, binary.BigEndian.Uint16(l[:]))
				if _, err := io.ReadFull(c, q); err == nil {
					r := zone(q, true)
					_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(r))), r...))
				}
			}
			c.Close()
		}
	}()
	return pc.LocalAddr().String()
}

func TestLookup(t *testing.T) {
	c := &Client{Server: server(t)}
	ctx := context.Background()
	a, err := c.Lookup(ctx, "WWW.Example.com.")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(a.CNAMEs, ">") != "www.example.com.edgekey.net>e1.a.akamaiedge.net" || len(a.V4) != 1 || len(a.V6) != 1 || a.V4[0].String() != "192.0.2.1" {
		t.Fatalf("%+v", a)
	}
	if a, err := c.Lookup(ctx, "nx.example.com"); err != nil || !a.NX {
		t.Fatalf("NXDOMAIN: %+v %v", a, err)
	}
	if _, err := c.Lookup(ctx, "fail.example.com"); !errors.Is(err, ErrServFail) {
		t.Fatalf("SERVFAIL: %v", err)
	}
	if a, err := c.Lookup(ctx, "big.example.com"); err != nil || len(a.V4) != 40 {
		t.Fatalf("TCP fallback: %d addresses, %v", len(a.V4), err)
	}
	if a, err := c.Lookup(ctx, "empty.example.com"); err != nil || a.NX || len(a.V4)+len(a.V6) != 0 {
		t.Fatalf("no data: %+v %v", a, err)
	}
}

func FuzzParse(f *testing.F) {
	q, _ := Query(7, "www.example.com", TypeA)
	f.Add(zone(q, false))
	f.Add([]byte{0, 0, 0x81, 0x80, 0, 0, 0, 1, 0, 0, 0, 0, 0xC0, 12})
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := Parse(b)
		if err == nil {
			r.Follow("www.example.com", TypeA)
		}
	})
}
