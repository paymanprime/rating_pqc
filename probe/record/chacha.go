package record

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"math/big"
	"math/bits"
)

// ChaCha20-Poly1305 (RFC 8439), for TLS_CHACHA20_POLY1305_SHA256 records.
// The standard library does not export it, and the checker opens only a few
// kilobytes per record, so this is written for clarity rather than speed:
// Poly1305 uses math/big. Tests check it against RFC 8439's vectors and
// against a real TLS 1.3 handshake.

func quarter(a, b, c, d uint32) (uint32, uint32, uint32, uint32) {
	a += b
	d = bits.RotateLeft32(d^a, 16)
	c += d
	b = bits.RotateLeft32(b^c, 12)
	a += b
	d = bits.RotateLeft32(d^a, 8)
	c += d
	b = bits.RotateLeft32(b^c, 7)
	return a, b, c, d
}

// chachaBlock returns one 64-byte keystream block (RFC 8439, 2.3).
func chachaBlock(key []byte, counter uint32, nonce []byte) [64]byte {
	var s [16]uint32
	s[0], s[1], s[2], s[3] = 0x61707865, 0x3320646e, 0x79622d32, 0x6b206574
	for i := 0; i < 8; i++ {
		s[4+i] = binary.LittleEndian.Uint32(key[4*i:])
	}
	s[12] = counter
	for i := 0; i < 3; i++ {
		s[13+i] = binary.LittleEndian.Uint32(nonce[4*i:])
	}
	w := s
	for i := 0; i < 10; i++ {
		w[0], w[4], w[8], w[12] = quarter(w[0], w[4], w[8], w[12])
		w[1], w[5], w[9], w[13] = quarter(w[1], w[5], w[9], w[13])
		w[2], w[6], w[10], w[14] = quarter(w[2], w[6], w[10], w[14])
		w[3], w[7], w[11], w[15] = quarter(w[3], w[7], w[11], w[15])
		w[0], w[5], w[10], w[15] = quarter(w[0], w[5], w[10], w[15])
		w[1], w[6], w[11], w[12] = quarter(w[1], w[6], w[11], w[12])
		w[2], w[7], w[8], w[13] = quarter(w[2], w[7], w[8], w[13])
		w[3], w[4], w[9], w[14] = quarter(w[3], w[4], w[9], w[14])
	}
	var out [64]byte
	for i := range s {
		binary.LittleEndian.PutUint32(out[4*i:], w[i]+s[i])
	}
	return out
}

func chachaXOR(key []byte, counter uint32, nonce, in []byte) []byte {
	out := make([]byte, len(in))
	for i := 0; i < len(in); i += 64 {
		ks := chachaBlock(key, counter, nonce)
		counter++
		for j := 0; j < 64 && i+j < len(in); j++ {
			out[i+j] = in[i+j] ^ ks[j]
		}
	}
	return out
}

var (
	p1305     = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	clamp1305 = new(big.Int).SetBytes([]byte{0x0f, 0xff, 0xff, 0xfc, 0x0f, 0xff, 0xff, 0xfc, 0x0f, 0xff, 0xff, 0xfc, 0x0f, 0xff, 0xff, 0xff})
	mod128    = new(big.Int).Lsh(big.NewInt(1), 128)
)

// leInt reads a little-endian number.
func leInt(b []byte) *big.Int {
	r := make([]byte, len(b))
	for i := range b {
		r[len(b)-1-i] = b[i]
	}
	return new(big.Int).SetBytes(r)
}

// poly1305 computes the tag of msg under a one-time key (RFC 8439, 2.5).
func poly1305(key, msg []byte) [16]byte {
	r := new(big.Int).And(leInt(key[:16]), clamp1305)
	s := leInt(key[16:32])
	acc := new(big.Int)
	for i := 0; i < len(msg); i += 16 {
		end := i + 16
		if end > len(msg) {
			end = len(msg)
		}
		n := leInt(append(append([]byte{}, msg[i:end]...), 1))
		acc.Add(acc, n)
		acc.Mul(acc, r)
		acc.Mod(acc, p1305)
	}
	acc.Add(acc, s)
	acc.Mod(acc, mod128)
	be := acc.FillBytes(make([]byte, 16))
	var tag [16]byte
	for i := range be {
		tag[15-i] = be[i]
	}
	return tag
}

func pad16(b []byte) []byte {
	if len(b)%16 == 0 {
		return b
	}
	return append(b, make([]byte, 16-len(b)%16)...)
}

// chachaPoly is the AEAD of RFC 8439, 2.8; only Open is needed.
type chachaPoly struct{ key []byte }

var errOpen = errors.New("chacha20poly1305: message authentication failed")

func (c chachaPoly) Open(dst, nonce, ciphertext, ad []byte) ([]byte, error) {
	if len(c.key) != 32 || len(nonce) != 12 || len(ciphertext) < 16 {
		return nil, errOpen
	}
	ct, tag := ciphertext[:len(ciphertext)-16], ciphertext[len(ciphertext)-16:]
	otk := chachaBlock(c.key, 0, nonce)
	var mac []byte
	mac = append(mac, pad16(append([]byte{}, ad...))...)
	mac = append(mac, pad16(append([]byte{}, ct...))...)
	mac = binary.LittleEndian.AppendUint64(mac, uint64(len(ad)))
	mac = binary.LittleEndian.AppendUint64(mac, uint64(len(ct)))
	want := poly1305(otk[:32], mac)
	if subtle.ConstantTimeCompare(want[:], tag) != 1 {
		return nil, errOpen
	}
	return append(dst, chachaXOR(c.key, 1, nonce, ct)...), nil
}
