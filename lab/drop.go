package lab

import (
	"bytes"
	"io"
	"net"
	"time"

	"github.com/paymanprime/rating_pqc/probe/tlsconfig"
)

// SegmentPayload is the TCP payload of one segment on a 1,500-byte MTU path:
// a hello larger than this arrives in two segments.
const SegmentPayload = 1460

// DropPolicy emulates a firewall or load balancer in front of a server, for
// the drop test (Stage 2 plan, lab configuration 19). A dropped hello is read
// in full and the connection is closed without an answer, which the probes
// record as lost.
type DropPolicy struct {
	// SplitOver drops a hello whose records exceed this many bytes, that is,
	// one that would span more than one segment: the "large hello lost" case.
	SplitOver int
	// DropHybrid drops a hello whose supported_groups names a hybrid or
	// pure post-quantum group: the "post-quantum hello lost" case.
	DropHybrid bool
}

// postQuantum are the groups DropHybrid looks for.
var postQuantum = map[uint16]bool{0x11EB: true, 0x11EC: true, 0x11ED: true, 0x6399: true, 0x0201: true, 0x0202: true}

// Drops reports whether the policy drops a hello of wireBytes bytes offering groups.
func (d DropPolicy) Drops(wireBytes int, groups []uint16) bool {
	if d.SplitOver > 0 && wireBytes > d.SplitOver {
		return true
	}
	if d.DropHybrid {
		for _, g := range groups {
			if postQuantum[g] {
				return true
			}
		}
	}
	return false
}

// DropTest is what R0.1's drop test must find for the cases it runs on: the
// plain hybrid server, the path that loses large hellos and the one that
// loses post-quantum hellos (Stage 2 plan, U-07). The canary checks it weekly
// over the internet against the lab host.
var DropTest = map[string]struct{ Has, Not []string }{
	"L10": {nil, []string{"SPLIT", "PQLOST"}},
	"L16": {[]string{"SPLIT"}, []string{"PQLOST"}},
	"L17": {[]string{"PQLOST"}, []string{"SPLIT"}},
}

// dropFor gives the policy in front of a case: L16 drops large hellos, L17
// hellos that offer a post-quantum group; the rest have none.
func dropFor(id string) *DropPolicy {
	switch id {
	case "L16":
		return &DropPolicy{SplitOver: SegmentPayload}
	case "L17":
		return &DropPolicy{DropHybrid: true}
	}
	return nil
}

// replayConn hands the TLS server the hello the policy already read.
type replayConn struct {
	net.Conn
	r io.Reader
}

func (c *replayConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// screen reads the first hello on c and applies the policy of the case its
// SNI names. It returns the connection to serve, or nil if the hello was dropped.
func (p *PKI) screen(c net.Conn) net.Conn {
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	var raw bytes.Buffer
	msg, err := tlsconfig.ReadClientHello(io.TeeReader(c, &raw))
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return &replayConn{Conn: c, r: io.MultiReader(bytes.NewReader(raw.Bytes()), c)} // let the TLS server answer it
	}
	h, err := tlsconfig.ParseClientHelloMessage(msg)
	if err == nil {
		if k, ok := p.Case(h.ServerName); ok && k.Drop != nil && k.Drop.Drops(raw.Len(), h.SupportedGroups) {
			return nil
		}
	}
	return &replayConn{Conn: c, r: io.MultiReader(bytes.NewReader(raw.Bytes()), c)}
}
