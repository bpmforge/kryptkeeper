// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package deps reads dependency manifests and lock files without running any
// tool, and reports the cryptographic libraries the catalogue knows (W42-06).
package deps

import (
	"errors"
	"sort"
)

// Dep is one declared or locked dependency. Line is the 1-based line of its
// entry where the format makes that cheap, else 1.
type Dep struct {
	Name    string
	Version string
	Line    int
}

// maxInput is the walker's file cap, enforced again here so a parser is safe
// on its own.
const maxInput = 2 << 20

var (
	errTooLarge  = errors.New("deps: input too large")
	errMalformed = errors.New("deps: malformed input")
)

func sortDeps(d []Dep) []Dep {
	sort.SliceStable(d, func(i, j int) bool {
		if d[i].Name != d[j].Name {
			return d[i].Name < d[j].Name
		}
		return d[i].Version < d[j].Version
	})
	return d
}

// lines splits on \n, trimming a trailing \r, and numbers from 1.
func lines(b []byte) []string { return splitLines(string(b)) }
