// Package textproto parses the protocol-buffer text format into a generic tree.
//
// The Chrome Root Store is published as a text-format RootStore message. The
// Stage 0 plan proposed generated protobuf code and prototext; the build keeps
// to the standard library, so this small strict parser reads the text format
// and the root-store loader maps the tree onto the schema itself, refusing
// fields it does not know where an unknown field could change trust.
package textproto

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Value is a scalar: Str holds a decoded string literal, Ident an identifier or
// number token as written.
type Value struct {
	IsString bool
	Str      string
	Ident    string
}

// Field is one name with either a scalar or a nested message. Repeated fields
// appear several times in order.
type Field struct {
	Name string
	Line int
	Val  *Value
	Msg  *Message
}

// Message is an ordered list of fields.
type Message struct{ Fields []Field }

// Get returns every field with name.
func (m *Message) Get(name string) []Field {
	var out []Field
	for _, f := range m.Fields {
		if f.Name == name {
			out = append(out, f)
		}
	}
	return out
}

type tokKind int

const (
	tEOF tokKind = iota
	tIdent
	tString
	tPunct
)

type token struct {
	kind tokKind
	text string // identifier, number or punctuation; decoded value for strings
	line int
}

type lexer struct {
	s    string
	pos  int
	line int
	peek *token
}

func (l *lexer) errf(format string, a ...any) error {
	return fmt.Errorf("textproto: line %d: %s", l.line, fmt.Sprintf(format, a...))
}

func (l *lexer) next() (token, error) {
	if l.peek != nil {
		t := *l.peek
		l.peek = nil
		return t, nil
	}
	for l.pos < len(l.s) {
		c := l.s[l.pos]
		switch {
		case c == '\n':
			l.line++
			l.pos++
		case c == ' ' || c == '\t' || c == '\r':
			l.pos++
		case c == '#':
			for l.pos < len(l.s) && l.s[l.pos] != '\n' {
				l.pos++
			}
		default:
			goto tok
		}
	}
	return token{kind: tEOF, line: l.line}, nil
tok:
	c := l.s[l.pos]
	start := l.pos
	switch {
	case c == '"' || c == '\'':
		s, err := l.str(c)
		return token{tString, s, l.line}, err
	case strings.IndexByte("{}<>[]:;,", c) >= 0:
		l.pos++
		return token{tPunct, string(c), l.line}, nil
	case c == '-' || c == '.' || c == '_' || isAlnum(c):
		l.pos++
		for l.pos < len(l.s) && (isAlnum(l.s[l.pos]) || strings.IndexByte("_.-+", l.s[l.pos]) >= 0) {
			l.pos++
		}
		return token{tIdent, l.s[start:l.pos], l.line}, nil
	}
	return token{}, l.errf("unexpected character %q", c)
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func (l *lexer) unread(t token) { l.peek = &t }

// str reads a quoted string with the text format's escapes.
func (l *lexer) str(q byte) (string, error) {
	l.pos++
	var b strings.Builder
	for {
		if l.pos >= len(l.s) || l.s[l.pos] == '\n' {
			return "", l.errf("unterminated string")
		}
		c := l.s[l.pos]
		l.pos++
		if c == q {
			return b.String(), nil
		}
		if c != '\\' {
			b.WriteByte(c)
			continue
		}
		if l.pos >= len(l.s) {
			return "", l.errf("bad escape")
		}
		e := l.s[l.pos]
		l.pos++
		switch e {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'f':
			b.WriteByte('\f')
		case 'v':
			b.WriteByte('\v')
		case '\\', '\'', '"', '?':
			b.WriteByte(e)
		case 'x', 'X':
			n := 0
			for n < 2 && l.pos+n < len(l.s) && isHex(l.s[l.pos+n]) {
				n++
			}
			if n == 0 {
				return "", l.errf("bad \\x escape")
			}
			v, _ := strconv.ParseUint(l.s[l.pos:l.pos+n], 16, 8)
			b.WriteByte(byte(v))
			l.pos += n
		case 'u', 'U':
			n := 4
			if e == 'U' {
				n = 8
			}
			if l.pos+n > len(l.s) {
				return "", l.errf("bad \\%c escape", e)
			}
			v, err := strconv.ParseUint(l.s[l.pos:l.pos+n], 16, 32)
			if err != nil || !utf8.ValidRune(rune(v)) {
				return "", l.errf("bad \\%c escape", e)
			}
			b.WriteRune(rune(v))
			l.pos += n
		default:
			if e >= '0' && e <= '7' {
				n := 1
				for n < 3 && l.pos-1+n < len(l.s) && l.s[l.pos-1+n] >= '0' && l.s[l.pos-1+n] <= '7' {
					n++
				}
				v, _ := strconv.ParseUint(l.s[l.pos-1:l.pos-1+n], 8, 16)
				if v > 255 {
					return "", l.errf("octal escape out of range")
				}
				b.WriteByte(byte(v))
				l.pos += n - 1
				continue
			}
			return "", l.errf("unknown escape \\%c", e)
		}
	}
}

func isHex(c byte) bool { return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }

// maxDepth bounds nesting; the root store uses three levels.
const maxDepth = 32

// Parse parses a text-format message.
func Parse(src []byte) (*Message, error) {
	if !utf8.Valid(src) {
		return nil, errors.New("textproto: input is not UTF-8")
	}
	l := &lexer{s: string(src), line: 1}
	m, err := parseMessage(l, "", 0)
	if err != nil {
		return nil, err
	}
	return m, nil
}

func parseMessage(l *lexer, end string, depth int) (*Message, error) {
	if depth > maxDepth {
		return nil, l.errf("nesting too deep")
	}
	m := &Message{}
	for {
		t, err := l.next()
		if err != nil {
			return nil, err
		}
		switch {
		case t.kind == tEOF:
			if end != "" {
				return nil, l.errf("missing %q", end)
			}
			return m, nil
		case t.kind == tPunct && t.text == end:
			return m, nil
		case t.kind != tIdent || !validName(t.text):
			return nil, l.errf("expected a field name, got %q", t.text)
		}
		fs, err := parseField(l, t, depth)
		if err != nil {
			return nil, err
		}
		m.Fields = append(m.Fields, fs...)
		if s, err := l.next(); err != nil {
			return nil, err
		} else if !(s.kind == tPunct && (s.text == ";" || s.text == ",")) {
			l.unread(s)
		}
	}
}

func validName(s string) bool {
	if s == "" || !(s[0] == '_' || s[0] >= 'a' && s[0] <= 'z' || s[0] >= 'A' && s[0] <= 'Z') {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !(isAlnum(s[i]) || s[i] == '_') {
			return false
		}
	}
	return true
}

func parseField(l *lexer, name token, depth int) ([]Field, error) {
	t, err := l.next()
	if err != nil {
		return nil, err
	}
	colon := t.kind == tPunct && t.text == ":"
	if colon {
		if t, err = l.next(); err != nil {
			return nil, err
		}
	}
	switch {
	case t.kind == tPunct && (t.text == "{" || t.text == "<"):
		end := map[string]string{"{": "}", "<": ">"}[t.text]
		m, err := parseMessage(l, end, depth+1)
		if err != nil {
			return nil, err
		}
		return []Field{{Name: name.text, Line: name.line, Msg: m}}, nil
	case t.kind == tPunct && t.text == "[" && colon:
		var out []Field
		for first := true; ; first = false {
			x, err := l.next()
			if err != nil {
				return nil, err
			}
			if x.kind == tPunct && x.text == "]" && first {
				return out, nil
			}
			l.unread(x)
			fs, err := parseListItem(l, name, depth)
			if err != nil {
				return nil, err
			}
			out = append(out, fs)
			sep, err := l.next()
			if err != nil {
				return nil, err
			}
			if sep.kind == tPunct && sep.text == "]" {
				return out, nil
			}
			if !(sep.kind == tPunct && sep.text == ",") {
				return nil, l.errf("expected ',' or ']' in list")
			}
		}
	case !colon:
		return nil, l.errf("expected ':' after %s", name.text)
	}
	l.unread(t)
	v, err := parseScalar(l)
	if err != nil {
		return nil, err
	}
	return []Field{{Name: name.text, Line: name.line, Val: v}}, nil
}

func parseListItem(l *lexer, name token, depth int) (Field, error) {
	t, err := l.next()
	if err != nil {
		return Field{}, err
	}
	if t.kind == tPunct && (t.text == "{" || t.text == "<") {
		end := map[string]string{"{": "}", "<": ">"}[t.text]
		m, err := parseMessage(l, end, depth+1)
		return Field{Name: name.text, Line: name.line, Msg: m}, err
	}
	l.unread(t)
	v, err := parseScalar(l)
	return Field{Name: name.text, Line: name.line, Val: v}, err
}

func parseScalar(l *lexer) (*Value, error) {
	t, err := l.next()
	if err != nil {
		return nil, err
	}
	switch t.kind {
	case tString:
		s := t.text
		for { // adjacent string literals concatenate
			n, err := l.next()
			if err != nil {
				return nil, err
			}
			if n.kind != tString {
				l.unread(n)
				break
			}
			s += n.text
		}
		return &Value{IsString: true, Str: s}, nil
	case tIdent:
		return &Value{Ident: t.text}, nil
	}
	return nil, l.errf("expected a value, got %q", t.text)
}

// Errors returned by the typed accessors.
var errType = errors.New("textproto: wrong value type")

// String returns a string field's value.
func (f Field) String() (string, error) {
	if f.Val == nil || !f.Val.IsString {
		return "", fmt.Errorf("%w: %s at line %d is not a string", errType, f.Name, f.Line)
	}
	return f.Val.Str, nil
}

// Int returns an integer field's value (decimal, hex or octal).
func (f Field) Int() (int64, error) {
	if f.Val == nil || f.Val.IsString {
		return 0, fmt.Errorf("%w: %s at line %d is not a number", errType, f.Name, f.Line)
	}
	return strconv.ParseInt(f.Val.Ident, 0, 64)
}

// Uint returns an unsigned integer field's value.
func (f Field) Uint() (uint64, error) {
	if f.Val == nil || f.Val.IsString {
		return 0, fmt.Errorf("%w: %s at line %d is not a number", errType, f.Name, f.Line)
	}
	return strconv.ParseUint(f.Val.Ident, 0, 64)
}

// Bool returns a bool field's value.
func (f Field) Bool() (bool, error) {
	if f.Val == nil || f.Val.IsString {
		return false, fmt.Errorf("%w: %s at line %d is not a bool", errType, f.Name, f.Line)
	}
	switch f.Val.Ident {
	case "true", "True", "t", "1":
		return true, nil
	case "false", "False", "f", "0":
		return false, nil
	}
	return false, fmt.Errorf("%w: %s at line %d: %q", errType, f.Name, f.Line, f.Val.Ident)
}
