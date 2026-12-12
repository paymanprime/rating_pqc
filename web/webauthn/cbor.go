package webauthn

import (
	"encoding/binary"
	"errors"
	"fmt"
)

// A small CBOR decoder (RFC 8949) for what WebAuthn sends: unsigned and
// negative integers, byte and text strings, arrays, maps and the simple
// values. Indefinite lengths, tags and floats are refused; nesting and sizes
// are bounded.

var errCBOR = errors.New("webauthn: malformed CBOR")

const maxDepth = 8

type decoder struct {
	b   []byte
	pos int
}

// decodeCBOR decodes one item and returns it with the bytes it used.
// Integers come back as int64, byte strings as []byte, text as string,
// arrays as []any and maps as map[any]any (keys int64 or string).
func decodeCBOR(b []byte) (any, int, error) {
	d := &decoder{b: b}
	v, err := d.item(0)
	return v, d.pos, err
}

func (d *decoder) head() (major byte, arg uint64, err error) {
	if d.pos >= len(d.b) {
		return 0, 0, errCBOR
	}
	ib := d.b[d.pos]
	d.pos++
	major, info := ib>>5, ib&0x1f
	switch {
	case info < 24:
		return major, uint64(info), nil
	case info <= 27:
		n := 1 << (info - 24)
		if d.pos+n > len(d.b) {
			return 0, 0, errCBOR
		}
		var v uint64
		for _, c := range d.b[d.pos : d.pos+n] {
			v = v<<8 | uint64(c)
		}
		d.pos += n
		return major, v, nil
	}
	return 0, 0, fmt.Errorf("%w: indefinite length or reserved value", errCBOR)
}

func (d *decoder) item(depth int) (any, error) {
	if depth > maxDepth {
		return nil, fmt.Errorf("%w: nested too deep", errCBOR)
	}
	major, arg, err := d.head()
	if err != nil {
		return nil, err
	}
	switch major {
	case 0:
		if arg > 1<<62 {
			return nil, errCBOR
		}
		return int64(arg), nil
	case 1:
		if arg > 1<<62 {
			return nil, errCBOR
		}
		return -1 - int64(arg), nil
	case 2, 3:
		if arg > uint64(len(d.b)-d.pos) {
			return nil, errCBOR
		}
		s := d.b[d.pos : d.pos+int(arg)]
		d.pos += int(arg)
		if major == 2 {
			return append([]byte(nil), s...), nil
		}
		return string(s), nil
	case 4:
		if arg > uint64(len(d.b)-d.pos) {
			return nil, errCBOR
		}
		out := make([]any, 0, arg)
		for i := uint64(0); i < arg; i++ {
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
		}
		return out, nil
	case 5:
		if arg > uint64(len(d.b)-d.pos)/2 {
			return nil, errCBOR
		}
		out := make(map[any]any, arg)
		for i := uint64(0); i < arg; i++ {
			k, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			switch k.(type) {
			case int64, string:
			default:
				return nil, fmt.Errorf("%w: a map key that is not an integer or text", errCBOR)
			}
			if _, dup := out[k]; dup {
				return nil, fmt.Errorf("%w: a duplicate map key", errCBOR)
			}
			v, err := d.item(depth + 1)
			if err != nil {
				return nil, err
			}
			out[k] = v
		}
		return out, nil
	case 7:
		switch arg {
		case 20:
			return false, nil
		case 21:
			return true, nil
		case 22:
			return nil, nil
		}
	}
	return nil, fmt.Errorf("%w: unsupported item (major type %d)", errCBOR, major)
}

func u16(b []byte) int { return int(binary.BigEndian.Uint16(b)) }
