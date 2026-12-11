//go:build go1.27

// The pinned TLS behaviour for this package's tests, as in the binaries:
// Go 1.27 demotes X25519 and P-256 unless tlsdemote256ecc=0.

//go:debug tlsdemote256ecc=0

package codecprobe
