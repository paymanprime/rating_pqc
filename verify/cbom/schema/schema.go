// Package schema validates a document against the official CycloneDX JSON
// schemas (draft-07), which are embedded unchanged (cyclonedx/, Apache 2.0;
// SOURCE names the commit). It implements the part of JSON Schema draft-07
// those schemas use: type, enum, const, properties, required,
// additionalProperties, patternProperties, items, minItems, maxItems,
// uniqueItems, minLength, maxLength, pattern, minimum, maximum and their
// exclusive forms, allOf, anyOf, oneOf, not, if/then/else, and $ref within
// and across the files. "format" is an annotation, as in draft-07's default
// behaviour, and is not asserted.
//
// The repository keeps to the standard library and one database driver, and
// no JSON Schema module could be vendored; TestKeywordsCovered fails if an
// embedded schema uses a keyword this package does not handle.
package schema

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"math"
	"path"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"
)

//go:embed cyclonedx/*.json
var files embed.FS

// Error is one way the document breaks the schema.
type Error struct {
	Path    string // JSON pointer into the document
	Message string
}

func (e Error) String() string {
	p := e.Path
	if p == "" {
		p = "/"
	}
	return p + ": " + e.Message
}

// MaxErrors bounds what one validation reports.
const MaxErrors = 50

type validator struct {
	docs map[string]any // file name -> decoded schema
	mu   sync.Mutex
	res  map[string]*regexp.Regexp
}

var (
	once sync.Once
	v    *validator
	verr error
)

func load() (*validator, error) {
	once.Do(func() {
		v = &validator{docs: map[string]any{}, res: map[string]*regexp.Regexp{}}
		ents, err := files.ReadDir("cyclonedx")
		if err != nil {
			verr = err
			return
		}
		for _, e := range ents {
			b, err := files.ReadFile("cyclonedx/" + e.Name())
			if err != nil {
				verr = err
				return
			}
			var d any
			if err := json.Unmarshal(b, &d); err != nil {
				verr = fmt.Errorf("schema %s: %w", e.Name(), err)
				return
			}
			v.docs[e.Name()] = d
		}
	})
	return v, verr
}

// ForSpec names the schema file for a CycloneDX specVersion.
func ForSpec(spec string) (string, bool) {
	switch spec {
	case "1.6", "1.7":
		return "bom-" + spec + ".schema.json", true
	}
	return "", false
}

// Validate checks raw JSON against the named embedded schema.
func Validate(file string, raw []byte) ([]Error, error) {
	vd, err := load()
	if err != nil {
		return nil, err
	}
	root, ok := vd.docs[file]
	if !ok {
		return nil, fmt.Errorf("schema: no schema %q", file)
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var inst any
	if err := d.Decode(&inst); err != nil {
		return []Error{{"", "not JSON: " + err.Error()}}, nil
	}
	var errs []Error
	vd.check(file, root, inst, "", &errs, 0)
	if len(errs) > MaxErrors {
		errs = errs[:MaxErrors]
	}
	return errs, nil
}

const maxDepth = 200

func (vd *validator) re(p string) (*regexp.Regexp, error) {
	vd.mu.Lock()
	defer vd.mu.Unlock()
	if r, ok := vd.res[p]; ok {
		return r, nil
	}
	r, err := regexp.Compile(p)
	if err != nil {
		return nil, err
	}
	vd.res[p] = r
	return r, nil
}

// resolve follows a $ref from file: "other.json#/definitions/x", "#/x" or "other.json".
func (vd *validator) resolve(file, ref string) (string, any, error) {
	target, frag, _ := strings.Cut(ref, "#")
	if target != "" {
		if strings.Contains(target, "://") {
			target = path.Base(target)
		}
		file = target
	}
	doc, ok := vd.docs[file]
	if !ok {
		return "", nil, fmt.Errorf("unresolved $ref %q", ref)
	}
	cur := doc
	if frag == "" || frag == "/" {
		return file, cur, nil
	}
	for _, tok := range strings.Split(strings.TrimPrefix(frag, "/"), "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		switch c := cur.(type) {
		case map[string]any:
			nx, ok := c[tok]
			if !ok {
				return "", nil, fmt.Errorf("unresolved $ref %q", ref)
			}
			cur = nx
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(c) {
				return "", nil, fmt.Errorf("unresolved $ref %q", ref)
			}
			cur = c[i]
		default:
			return "", nil, fmt.Errorf("unresolved $ref %q", ref)
		}
	}
	return file, cur, nil
}

func typeOf(x any) string {
	switch t := x.(type) {
	case nil:
		return "null"
	case bool:
		return "boolean"
	case string:
		return "string"
	case json.Number:
		if f, err := t.Float64(); err == nil && f == math.Trunc(f) && !strings.ContainsAny(string(t), ".eE") {
			return "integer"
		}
		return "number"
	case []any:
		return "array"
	case map[string]any:
		return "object"
	}
	return "unknown"
}

func typeMatches(want string, x any) bool {
	got := typeOf(x)
	return want == got || (want == "number" && got == "integer")
}

func num(x any) (float64, bool) {
	n, ok := x.(json.Number)
	if !ok {
		f, ok := x.(float64)
		return f, ok
	}
	f, err := n.Float64()
	return f, err == nil
}

// equal compares JSON values, numbers by value.
func equal(a, b any) bool {
	fa, oka := num(a)
	fb, okb := num(b)
	if oka && okb {
		return fa == fb
	}
	switch x := a.(type) {
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for i := range x {
			if !equal(x[i], y[i]) {
				return false
			}
		}
		return true
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok || len(x) != len(y) {
			return false
		}
		for k, xv := range x {
			yv, ok := y[k]
			if !ok || !equal(xv, yv) {
				return false
			}
		}
		return true
	}
	return reflect.DeepEqual(a, b)
}

func (vd *validator) check(file string, schema, inst any, at string, errs *[]Error, depth int) {
	if len(*errs) > MaxErrors {
		return
	}
	fail := func(f string, a ...any) { *errs = append(*errs, Error{at, fmt.Sprintf(f, a...)}) }
	if depth > maxDepth {
		fail("schema nesting too deep")
		return
	}
	switch s := schema.(type) {
	case bool:
		if !s {
			fail("not allowed here")
		}
		return
	case map[string]any:
		vd.checkObject(file, s, inst, at, errs, depth, fail)
	default:
		fail("malformed schema")
	}
}

func (vd *validator) sub(file string, schema, inst any, at string, depth int) []Error {
	var e []Error
	vd.check(file, schema, inst, at, &e, depth+1)
	return e
}

func (vd *validator) checkObject(file string, s map[string]any, inst any, at string, errs *[]Error, depth int, fail func(string, ...any)) {
	if ref, ok := s["$ref"].(string); ok { // draft-07: $ref ignores its siblings
		f, target, err := vd.resolve(file, ref)
		if err != nil {
			fail("%v", err)
			return
		}
		vd.check(f, target, inst, at, errs, depth+1)
		return
	}
	if t, ok := s["type"]; ok {
		var types []string
		switch tt := t.(type) {
		case string:
			types = []string{tt}
		case []any:
			for _, x := range tt {
				if str, ok := x.(string); ok {
					types = append(types, str)
				}
			}
		}
		match := false
		for _, w := range types {
			match = match || typeMatches(w, inst)
		}
		if !match {
			fail("is %s, want %s", typeOf(inst), strings.Join(types, " or "))
			return
		}
	}
	if e, ok := s["enum"].([]any); ok {
		in := false
		for _, x := range e {
			in = in || equal(x, inst)
		}
		if !in {
			fail("value %s is not one of the allowed values", short(inst))
		}
	}
	if c, ok := s["const"]; ok && !equal(c, inst) {
		fail("must be %s", short(c))
	}
	switch x := inst.(type) {
	case string:
		n := utf8.RuneCountInString(x)
		if m, ok := num(s["minLength"]); ok && float64(n) < m {
			fail("shorter than %v characters", m)
		}
		if m, ok := num(s["maxLength"]); ok && float64(n) > m {
			fail("longer than %v characters", m)
		}
		if p, ok := s["pattern"].(string); ok {
			r, err := vd.re(p)
			if err != nil {
				fail("schema pattern %q: %v", p, err)
			} else if !r.MatchString(x) {
				fail("%s does not match %s", short(x), p)
			}
		}
	case json.Number:
		f, _ := x.Float64()
		if m, ok := num(s["minimum"]); ok && f < m {
			fail("less than %v", m)
		}
		if m, ok := num(s["maximum"]); ok && f > m {
			fail("more than %v", m)
		}
		if m, ok := num(s["exclusiveMinimum"]); ok && f <= m {
			fail("not more than %v", m)
		}
		if m, ok := num(s["exclusiveMaximum"]); ok && f >= m {
			fail("not less than %v", m)
		}
	case []any:
		if m, ok := num(s["minItems"]); ok && float64(len(x)) < m {
			fail("fewer than %v items", m)
		}
		if m, ok := num(s["maxItems"]); ok && float64(len(x)) > m {
			fail("more than %v items", m)
		}
		if u, _ := s["uniqueItems"].(bool); u {
			for i := 0; i < len(x); i++ {
				for j := i + 1; j < len(x); j++ {
					if equal(x[i], x[j]) {
						fail("items %d and %d are the same", i, j)
						i, j = len(x), len(x)
					}
				}
			}
		}
		switch it := s["items"].(type) {
		case map[string]any, bool:
			for i, el := range x {
				vd.check(file, it, el, at+"/"+strconv.Itoa(i), errs, depth+1)
			}
		case []any:
			for i, el := range x {
				if i < len(it) {
					vd.check(file, it[i], el, at+"/"+strconv.Itoa(i), errs, depth+1)
				} else if ai, ok := s["additionalItems"]; ok {
					vd.check(file, ai, el, at+"/"+strconv.Itoa(i), errs, depth+1)
				}
			}
		}
	case map[string]any:
		if req, ok := s["required"].([]any); ok {
			for _, r := range req {
				if name, _ := r.(string); name != "" {
					if _, ok := x[name]; !ok {
						fail("%q is required", name)
					}
				}
			}
		}
		props, _ := s["properties"].(map[string]any)
		pats, _ := s["patternProperties"].(map[string]any)
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := at + "/" + strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1")
			matched := false
			if ps, ok := props[k]; ok {
				matched = true
				vd.check(file, ps, x[k], p, errs, depth+1)
			}
			for pat, ps := range pats {
				r, err := vd.re(pat)
				if err == nil && r.MatchString(k) {
					matched = true
					vd.check(file, ps, x[k], p, errs, depth+1)
				}
			}
			if !matched {
				if ap, ok := s["additionalProperties"]; ok {
					if b, isBool := ap.(bool); isBool && !b {
						fail("property %q is not allowed", k)
					} else if !isBool {
						vd.check(file, ap, x[k], p, errs, depth+1)
					}
				}
			}
		}
	}
	if all, ok := s["allOf"].([]any); ok {
		for _, sc := range all {
			vd.check(file, sc, inst, at, errs, depth+1)
		}
	}
	if anyOf, ok := s["anyOf"].([]any); ok {
		pass := false
		for _, sc := range anyOf {
			if len(vd.sub(file, sc, inst, at, depth)) == 0 {
				pass = true
				break
			}
		}
		if !pass {
			fail("matches none of %d alternatives (anyOf)", len(anyOf))
		}
	}
	if oneOf, ok := s["oneOf"].([]any); ok {
		n := 0
		for _, sc := range oneOf {
			if len(vd.sub(file, sc, inst, at, depth)) == 0 {
				n++
			}
		}
		if n != 1 {
			fail("matches %d of %d alternatives, want exactly one (oneOf)", n, len(oneOf))
		}
	}
	if not, ok := s["not"]; ok && len(vd.sub(file, not, inst, at, depth)) == 0 {
		fail("matches a schema it must not (not)")
	}
	if cond, ok := s["if"]; ok {
		if len(vd.sub(file, cond, inst, at, depth)) == 0 {
			if th, ok := s["then"]; ok {
				vd.check(file, th, inst, at, errs, depth+1)
			}
		} else if el, ok := s["else"]; ok {
			vd.check(file, el, inst, at, errs, depth+1)
		}
	}
}

func short(x any) string {
	b, _ := json.Marshal(x)
	if len(b) > 60 {
		return string(b[:57]) + "..."
	}
	return string(b)
}

// Keywords lists the keywords this package acts on, and those it accepts as
// annotations.
var Keywords = map[string]bool{
	"$ref": true, "type": true, "enum": true, "const": true, "properties": true, "required": true,
	"additionalProperties": true, "patternProperties": true, "items": true, "additionalItems": true, "minItems": true,
	"maxItems": true, "uniqueItems": true, "minLength": true, "maxLength": true, "pattern": true, "minimum": true,
	"maximum": true, "exclusiveMinimum": true, "exclusiveMaximum": true, "allOf": true, "anyOf": true, "oneOf": true,
	"not": true, "if": true, "then": true, "else": true,
	// annotations and structure
	"$schema": true, "$id": true, "$comment": true, "title": true, "description": true, "examples": true, "default": true,
	"definitions": true, "format": true, "deprecated": true, "meta:enum": true, "readOnly": true, "writeOnly": true,
	"contentEncoding": true, "contentMediaType": true,
}

// Files lists the embedded schemas, for tests.
func Files() map[string]any {
	vd, err := load()
	if err != nil {
		return nil
	}
	return vd.docs
}
