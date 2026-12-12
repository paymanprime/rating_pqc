// Package psl implements the Public Suffix List algorithm over a copy of the list
// compiled into the binary. The list is refreshed by a weekly pull request
// (the refresh-pins workflow), so a change of suffixes is reviewed like code.
//
// The Stage 0 plan named golang.org/x/net/publicsuffix for this. The build keeps
// to the standard library, so the same list and algorithm live here instead; the
// behaviour (ICANN and private sections, wildcards, exceptions, implicit "*"
// rule) is the one https://publicsuffix.org/list/ specifies.
package psl

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
)

//go:embed public_suffix_list.dat
var listData []byte

type rule struct {
	icann     bool
	exception bool
}

var (
	once  sync.Once
	rules map[string]rule // key: rule text without "!" (wildcards keep "*.")
)

func load() {
	rules = map[string]rule{}
	icann := false
	sc := bufio.NewScanner(bytes.NewReader(listData))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.Contains(line, "===BEGIN ICANN DOMAINS==="):
			icann = true
			continue
		case strings.Contains(line, "===END ICANN DOMAINS==="):
			icann = false
			continue
		case line == "" || strings.HasPrefix(line, "//"):
			continue
		}
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			line = line[:i]
		}
		r := rule{icann: icann}
		if strings.HasPrefix(line, "!") {
			r.exception = true
			line = line[1:]
		}
		rules[strings.ToLower(line)] = r
	}
}

// Version identifies the compiled-in list by the SHA-256 of its bytes.
func Version() string {
	h := sha256.Sum256(listData)
	return hex.EncodeToString(h[:])
}

// PublicSuffix returns the public suffix of an ASCII domain name and whether the
// rule that produced it is in the ICANN section.
func PublicSuffix(domain string) (suffix string, icann bool) {
	once.Do(load)
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	labels := strings.Split(domain, ".")
	best, bestICANN := 1, false // the implicit "*" rule
	matched := false
	for i := range labels {
		cand := strings.Join(labels[i:], ".")
		n := len(labels) - i
		if r, ok := rules[cand]; ok {
			if r.exception {
				return strings.Join(labels[i+1:], "."), r.icann
			}
			if !matched || n > best {
				best, bestICANN, matched = n, r.icann, true
			}
		}
		if i+1 < len(labels) {
			wild := "*." + strings.Join(labels[i+1:], ".")
			if r, ok := rules[wild]; ok && !r.exception {
				if !matched || n > best {
					best, bestICANN, matched = n, r.icann, true
				}
			}
		}
	}
	if best > len(labels) {
		best = len(labels)
	}
	return strings.Join(labels[len(labels)-best:], "."), bestICANN
}

// IsPublicSuffix reports whether domain is itself a public suffix, such as "com",
// "co.uk" or "s3.amazonaws.com".
func IsPublicSuffix(domain string) bool {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	s, _ := PublicSuffix(d)
	return s == d
}

// ErrIsSuffix is returned when a name has no registrable part.
var ErrIsSuffix = errors.New("psl: name is a public suffix")

// EffectiveTLDPlusOne returns the registrable domain: the public suffix plus one
// more label ("example.co.uk" for "www.example.co.uk").
func EffectiveTLDPlusOne(domain string) (string, error) {
	d := strings.TrimSuffix(strings.ToLower(domain), ".")
	s, _ := PublicSuffix(d)
	if len(d) <= len(s) {
		return "", ErrIsSuffix
	}
	rest := strings.TrimSuffix(d[:len(d)-len(s)], ".")
	if rest == "" || strings.HasSuffix(rest, ".") {
		return "", ErrIsSuffix
	}
	if i := strings.LastIndex(rest, "."); i >= 0 {
		rest = rest[i+1:]
	}
	return rest + "." + s, nil
}
