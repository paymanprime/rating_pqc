// Package idna maps internationalised domain names to their ASCII form
// (Punycode, RFC 3492, with the "xn--" prefix of RFC 5890).
//
// It stands in for golang.org/x/net/idna, which the build cannot fetch. It is
// deliberately stricter than UTS #46: instead of mapping compatibility
// characters it refuses them, with a reason the user can act on. Fullwidth
// ASCII and the ideographic full stops are mapped, as UTS #46 maps them,
// because East Asian keyboards produce them routinely. Labels are not
// normalised to NFC (the standard library has no normalisation tables); a
// name typed in decomposed form maps to a different ASCII name, which then
// fails to resolve and is reported as not found. The bidi and contextual
// rules of RFC 5893 and RFC 5892 are not applied, for the same reason.
package idna

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Error explains why a name was refused.
type Error struct{ Reason string }

func (e *Error) Error() string { return e.Reason }

func refuse(format string, args ...any) error { return &Error{fmt.Sprintf(format, args...)} }

// ToASCII maps a name to ASCII. ASCII labels are lower-cased and returned as
// they are, except that "xn--" labels must decode correctly. The result is
// not otherwise checked as a host name; callers do that.
func ToASCII(name string) (string, error) {
	name = mapDots(name)
	labels := strings.Split(name, ".")
	for i, l := range labels {
		a, err := labelToASCII(l)
		if err != nil {
			return "", err
		}
		labels[i] = a
	}
	return strings.Join(labels, "."), nil
}

// mapDots maps the ideographic and fullwidth full stops to ".".
func mapDots(s string) string {
	return strings.NewReplacer("。", ".", "．", ".", "｡", ".").Replace(s)
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func labelToASCII(l string) (string, error) {
	if isASCII(l) {
		l = strings.ToLower(l)
		if strings.HasPrefix(l, "xn--") {
			u, err := Decode(l[4:])
			if err != nil {
				return "", refuse("label %q is not valid Punycode", l)
			}
			if isASCII(u) {
				return "", refuse("label %q encodes only ASCII characters", l)
			}
			if _, err := checkUnicode(u); err != nil {
				return "", err
			}
			if again, err := Encode(u); err != nil || "xn--"+again != l {
				return "", refuse("label %q is not in canonical form", l)
			}
		}
		return l, nil
	}
	u, err := checkUnicode(l)
	if err != nil {
		return "", err
	}
	if isASCII(u) { // only fullwidth ASCII, now mapped
		return strings.ToLower(u), nil
	}
	enc, err := Encode(u)
	if err != nil {
		return "", refuse("label %q cannot be encoded", l)
	}
	out := "xn--" + enc
	if len(out) > 63 {
		return "", refuse("label %q is longer than 63 characters once encoded", l)
	}
	return out, nil
}

// checkUnicode maps fullwidth ASCII and lower-cases a Unicode label, then
// refuses what cannot safely be encoded.
func checkUnicode(l string) (string, error) {
	var rs []rune
	for _, r := range l {
		if r >= 0xFF01 && r <= 0xFF5E { // fullwidth ASCII
			r -= 0xFEE0
		}
		if compatibility(r) {
			return "", refuse("label %q contains the compatibility character %U; type the plain form instead", l, r)
		}
		rs = append(rs, unicode.ToLower(r))
	}
	if len(rs) == 0 {
		return "", refuse("empty label")
	}
	if unicode.Is(unicode.M, rs[0]) {
		return "", refuse("label %q begins with a combining mark", l)
	}
	if rs[0] == '-' || rs[len(rs)-1] == '-' {
		return "", refuse("label %q begins or ends with a hyphen", l)
	}
	if len(rs) >= 4 && rs[2] == '-' && rs[3] == '-' {
		return "", refuse("label %q has hyphens in the third and fourth positions", l)
	}
	for _, r := range rs {
		switch {
		case r == '-', r < utf8.RuneSelf && (r >= 'a' && r <= 'z' || r >= '0' && r <= '9'):
		case r < utf8.RuneSelf:
			return "", refuse("label %q contains %q", l, r)
		case unicode.Is(unicode.Cf, r), unicode.IsSpace(r), unicode.Is(unicode.Cc, r):
			return "", refuse("label %q contains the invisible character %U", l, r)
		case unicode.IsUpper(r) || unicode.IsTitle(r):
			return "", refuse("label %q contains %U, which has no lower-case form", l, r)
		case unicode.IsLetter(r), unicode.Is(unicode.M, r), unicode.Is(unicode.Nd, r):
		default:
			return "", refuse("label %q contains %U, which is not a letter or digit", l, r)
		}
	}
	return string(rs), nil
}

// compatibility reports characters that UTS #46 maps to other characters
// (ligatures, letter-like symbols, enclosed and mathematical forms,
// presentation forms, superscripts) or that lower-case to more than one
// character. They are refused rather than mapped.
func compatibility(r rune) bool {
	switch {
	case r == 0x00AA, r == 0x00BA, r == 0x00B2, r == 0x00B3, r == 0x00B9, r >= 0x00BC && r <= 0x00BE,
		r == 0x0130,                  // lower-cases to i and a combining dot
		r >= 0x2070 && r <= 0x209F,   // superscripts and subscripts
		r >= 0x2100 && r <= 0x218F,   // letter-like symbols, number forms
		r >= 0x2460 && r <= 0x24FF,   // enclosed alphanumerics
		r >= 0x3200 && r <= 0x33FF,   // enclosed and squared CJK
		r >= 0xFB00 && r <= 0xFDFF,   // ligatures, Arabic presentation forms A
		r >= 0xFE70 && r <= 0xFEFF,   // Arabic presentation forms B
		r >= 0xFF5F && r <= 0xFFEF,   // halfwidth and remaining fullwidth forms
		r >= 0x1D400 && r <= 0x1D7FF, // mathematical alphanumerics
		r >= 0x1F100 && r <= 0x1F1FF: // enclosed alphanumeric supplement
		return true
	}
	return false
}

// Punycode parameters (RFC 3492 section 5).
const (
	base        = 36
	tmin        = 1
	tmax        = 26
	skew        = 38
	damp        = 700
	initialBias = 72
	initialN    = 128
	maxRunes    = 256
)

var errOverflow = errors.New("punycode: overflow")

func adapt(delta, numPoints int, first bool) int {
	if first {
		delta /= damp
	} else {
		delta /= 2
	}
	delta += delta / numPoints
	k := 0
	for delta > ((base-tmin)*tmax)/2 {
		delta /= base - tmin
		k += base
	}
	return k + (base-tmin+1)*delta/(delta+skew)
}

func digit(d int) byte {
	if d < 26 {
		return byte('a' + d)
	}
	return byte('0' + d - 26)
}

func threshold(k, bias int) int {
	switch {
	case k <= bias:
		return tmin
	case k >= bias+tmax:
		return tmax
	}
	return k - bias
}

// Encode returns the Punycode of s, without the "xn--" prefix.
func Encode(s string) (string, error) {
	rs := []rune(s)
	if len(rs) > maxRunes {
		return "", errOverflow
	}
	var out []byte
	for _, r := range rs {
		if r < initialN {
			out = append(out, byte(r))
		}
	}
	b := len(out)
	h := b
	if b > 0 {
		out = append(out, '-')
	}
	n, delta, bias := initialN, 0, initialBias
	for h < len(rs) {
		m := rune(unicode.MaxRune + 1)
		for _, r := range rs {
			if int(r) >= n && r < m {
				m = r
			}
		}
		if (int(m)-n)*(h+1) > 1<<30 {
			return "", errOverflow
		}
		delta += (int(m) - n) * (h + 1)
		n = int(m)
		for _, r := range rs {
			if int(r) < n {
				delta++
			}
			if int(r) == n {
				q := delta
				for k := base; ; k += base {
					t := threshold(k, bias)
					if q < t {
						break
					}
					out = append(out, digit(t+(q-t)%(base-t)))
					q = (q - t) / (base - t)
				}
				out = append(out, digit(q))
				bias = adapt(delta, h+1, h == b)
				delta = 0
				h++
			}
		}
		delta++
		n++
	}
	return string(out), nil
}

// Decode reverses Encode. It refuses upper-case digits, so that every label
// has one encoding.
func Decode(s string) (string, error) {
	var rs []rune
	pos := 0
	if i := strings.LastIndexByte(s, '-'); i >= 0 {
		for _, c := range []byte(s[:i]) {
			if c >= utf8.RuneSelf {
				return "", errors.New("punycode: non-ASCII basic code point")
			}
			rs = append(rs, rune(c))
		}
		pos = i + 1
	}
	n, i, bias := initialN, 0, initialBias
	for pos < len(s) {
		oldi, w := i, 1
		for k := base; ; k += base {
			if pos >= len(s) {
				return "", errors.New("punycode: truncated")
			}
			c := s[pos]
			pos++
			var d int
			switch {
			case c >= 'a' && c <= 'z':
				d = int(c - 'a')
			case c >= '0' && c <= '9':
				d = int(c-'0') + 26
			default:
				return "", fmt.Errorf("punycode: bad digit %q", c)
			}
			if d > (1<<30-i)/w {
				return "", errOverflow
			}
			i += d * w
			t := threshold(k, bias)
			if d < t {
				break
			}
			if w > (1<<30)/(base-t) {
				return "", errOverflow
			}
			w *= base - t
		}
		bias = adapt(i-oldi, len(rs)+1, oldi == 0)
		if i/(len(rs)+1) > unicode.MaxRune-n {
			return "", errOverflow
		}
		n += i / (len(rs) + 1)
		i %= len(rs) + 1
		if n > unicode.MaxRune || (n >= 0xD800 && n <= 0xDFFF) || len(rs) >= maxRunes {
			return "", errors.New("punycode: invalid code point")
		}
		rs = append(rs[:i], append([]rune{rune(n)}, rs[i:]...)...)
		i++
	}
	return string(rs), nil
}
