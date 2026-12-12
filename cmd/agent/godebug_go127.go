//go:build go1.27

// Go 1.27 demotes X25519 and P-256 below P-384 in every hello and every
// server's preference. This binary keeps the order the probes were reviewed
// with (probe/tlsconfig); TestEveryBinaryPins fails without this file.

//go:debug tlsdemote256ecc=0

package main
