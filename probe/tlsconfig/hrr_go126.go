//go:build go1.26

package tlsconfig

import "crypto/tls"

// SawHelloRetryRequest reports whether the server sent a HelloRetryRequest.
func SawHelloRetryRequest(st tls.ConnectionState) (bool, bool) { return st.HelloRetryRequest, true }
