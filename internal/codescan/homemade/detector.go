// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package homemade finds cryptography written by hand: the constant tables of
// AES, SHA-1, SHA-256 and MD5, and RSA computed as raw modular
// exponentiation (W42-07, code.homemade_crypto). It reads tokens only, so a
// comment or a string never matches, and it works on every language the
// walker knows.
package homemade

import (
	"context"
	"strings"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

const (
	ruleTable = "KK0501"
	ruleRSA   = "KK0502"
)

// languages are the source languages the detector reads. c and cpp are only
// reached if the walker ever assigns them.
var languages = map[string]bool{
	"go": true, "java": true, "python": true, "javascript": true, "typescript": true,
	"csharp": true, "c": true, "cpp": true,
}

// vendoredDirs hold code that is not the repository's own, or build output: a
// dist or build directory holds a bundled copy of a library, not source.
var vendoredDirs = []string{"vendor", "third_party", "node_modules", "external", "dist", "build"}

// bundledSuffixes name minified and bundled output, the same copy of a library
// wherever it sits.
var bundledSuffixes = []string{".min.js", ".bundle.js"}

// libraryDirs name the reviewed libraries the catalogue knows: their
// implementations are the thing the rule tells everyone else to use. A
// directory matches by whole name; "x/crypto" is two names in a row.
var libraryDirs = [][]string{
	{"bouncycastle"}, {"cryptography"}, {"pycryptodome"}, {"crypto-js"},
	{"node-forge"}, {"noble"}, {"circl"}, {"x", "crypto"},
}

type detector struct{}

// New returns the home-made cryptography detector.
func New() codescan.Detector { return detector{} }

func (detector) Name() string { return "homemade" }

func (detector) Accepts(f *codescan.File) bool {
	return languages[f.Language] && !f.Test && !excludedPath(f.Path)
}

// excludedPath reports whether a file lives under vendored code or a
// catalogue library's own directory.
func excludedPath(p string) bool {
	segs := strings.Split(strings.ToLower(p), "/")
	for _, suf := range bundledSuffixes {
		if strings.HasSuffix(segs[len(segs)-1], suf) {
			return true
		}
	}
	if len(segs) > 0 {
		segs = segs[:len(segs)-1] // the file name is not a directory
	}
	for i, s := range segs {
		segs[i] = strings.TrimPrefix(s, "@")
	}
	for _, d := range vendoredDirs {
		for _, s := range segs {
			if s == d {
				return true
			}
		}
	}
	for _, lib := range libraryDirs {
	scan:
		for i := 0; i+len(lib) <= len(segs); i++ {
			for j, name := range lib {
				if segs[i+j] != name {
					continue scan
				}
			}
			return true
		}
	}
	return false
}

func (detector) Detect(_ context.Context, f *codescan.File, rs *rules.Set) ([]codescan.Hit, error) {
	toks := tokenize(f.Language, f.Content)
	var hits []codescan.Hit
	if r, ok := rs.ByID(ruleTable); ok {
		hits = append(hits, tableHits(toks, r)...)
	}
	if _, ok := rs.ByID(ruleRSA); ok {
		hits = append(hits, rsaHits(toks, f.Language)...)
	}
	return hits, nil
}
