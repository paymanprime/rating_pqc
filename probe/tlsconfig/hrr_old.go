//go:build !go1.26

package tlsconfig

import "crypto/tls"

// SawHelloRetryRequest reports whether the server sent a HelloRetryRequest.
// ConnectionState carries it from Go 1.26; older releases cannot report it,
// and the probe relies on the transcript alone.
func SawHelloRetryRequest(tls.ConnectionState) (bool, bool) { return false, false }
