//go:build go1.25

package tlsconfig

import "crypto/tls"

// NegotiatedGroup returns the key-exchange group of a completed handshake.
func NegotiatedGroup(st tls.ConnectionState) (tls.CurveID, bool) { return st.CurveID, true }
