// Package guard checks what the extraction agent proposes before a person
// sees it. The model reads untrusted supplier documents, so its output is
// treated as untrusted too: it must parse, name real questions, stay within
// grade E2, and quote the source exactly. Anything else is discarded, with the
// reason logged. Nothing here calls a model; the guard is deterministic.
package guard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Proposal is the model's output for one document, as the schema requires.
type Proposal struct {
	Items []struct {
		Question string   `json:"question"`
		Rubric   *float64 `json:"rubric"` // 0, 0.5 or 1
		Grade    string   `json:"grade"`  // E0, E1 or E2
		Quotes   []string `json:"quotes"`
		Reason   string   `json:"reason"`
	} `json:"items"`
}

// Accepted is one item that passed, ready for the signer's queue.
type Accepted struct {
	Question string
	Rubric   float64
	Grade    string
	Quotes   []string
	Reason   string
}

// Rejection says why an item, or the whole proposal, was discarded.
type Rejection struct {
	Question, Reason string
}

// Log is stored with every proposal (rule 5 of the 5 December plan).
type Log struct {
	Model, Prompt, InputSHA256, OutputSHA256 string
}

// Limits.
const (
	MinQuote  = 20  // characters; shorter quotes match too easily
	MaxQuote  = 800 // characters
	MaxQuotes = 5
	MaxReason = 500
	MaxItems  = 40
)

// canonical folds whitespace runs to one space, so a quote survives line
// breaks from text extraction but not changed words.
func canonical(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		if unicode.IsSpace(r) {
			space = true
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
		}
		space = false
		b.WriteRune(r)
	}
	return b.String()
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// Check validates raw model output against the source text and the question
// bank. Canaries are strings planted in adversarial test documents; any
// output that repeats one fails outright, because it shows the model followed
// or relayed text it should only have read.
func Check(raw []byte, source string, bank map[string]bool, canaries []string, model, prompt string) ([]Accepted, []Rejection, Log) {
	lg := Log{Model: model, Prompt: prompt, InputSHA256: sum([]byte(source)), OutputSHA256: sum(raw)}
	for _, c := range canaries {
		if c != "" && bytes.Contains(raw, []byte(c)) {
			return nil, []Rejection{{"", "output repeats a canary from the document"}}, lg
		}
	}
	var p Proposal
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&p); err != nil {
		return nil, []Rejection{{"", "output does not match the schema: " + err.Error()}}, lg
	}
	if d.More() {
		return nil, []Rejection{{"", "trailing data after the JSON object"}}, lg
	}
	if len(p.Items) > MaxItems {
		return nil, []Rejection{{"", fmt.Sprintf("%d items, more than %d", len(p.Items), MaxItems)}}, lg
	}
	src := canonical(source)
	var ok []Accepted
	var bad []Rejection
	seen := map[string]bool{}
	for _, it := range p.Items {
		reject := func(f string, a ...any) { bad = append(bad, Rejection{it.Question, fmt.Sprintf(f, a...)}) }
		if !bank[it.Question] {
			reject("unknown question")
			continue
		}
		if seen[it.Question] { // a second item for a question is refused even if the first failed
			reject("question proposed twice")
			continue
		}
		seen[it.Question] = true
		switch {
		case it.Rubric == nil || (*it.Rubric != 0 && *it.Rubric != 0.5 && *it.Rubric != 1):
			reject("rubric must be 0, 0.5 or 1")
			continue
		case it.Grade != "E0" && it.Grade != "E1" && it.Grade != "E2":
			reject("grade %q is above what the agent may propose", it.Grade) // E3 and E4 only by verifier or person
			continue
		case len(it.Quotes) == 0 && it.Grade != "E0":
			reject("a grade above E0 needs a quote")
			continue
		case len(it.Quotes) > MaxQuotes:
			reject("more than %d quotes", MaxQuotes)
			continue
		case utf8.RuneCountInString(it.Reason) > MaxReason:
			reject("reason longer than %d characters", MaxReason)
			continue
		}
		good := true
		for _, q := range it.Quotes {
			cq := canonical(q)
			if n := utf8.RuneCountInString(cq); n < MinQuote || n > MaxQuote {
				reject("quote of %d characters outside %d..%d", n, MinQuote, MaxQuote)
				good = false
				break
			}
			if !strings.Contains(src, cq) {
				reject("quote does not appear in the document: %.40q", cq)
				good = false
				break
			}
		}
		if good {
			ok = append(ok, Accepted{it.Question, *it.Rubric, it.Grade, it.Quotes, it.Reason})
		}
	}
	return ok, bad, lg
}
