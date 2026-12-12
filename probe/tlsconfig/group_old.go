//go:build !go1.25

package tlsconfig

import "crypto/tls"

// NegotiatedGroup returns the key-exchange group of a completed handshake.
// ConnectionState carries it from Go 1.25; older releases cannot report it.
func NegotiatedGroup(tls.ConnectionState) (tls.CurveID, bool) { return 0, false }
