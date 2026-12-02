// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package homemade

import (
	"strconv"
	"strings"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

// minRun is how many consecutive table entries a file must list. The window
// may start anywhere in the first anchor entries of the table, so an S-box
// whose first eight bytes are cut off still counts if the next eight are there.
const minRun = 8

// number is a numeric literal's value. Literals that are not integers
// (a float, a malformed one) have ok false and break a run.
type number struct {
	v  int64
	ok bool
}

// parseNumber reads an integer literal in any radix the supported languages
// use, ignoring digit separators and the u, l and n suffixes. A suffix letter
// is never a hex digit, so stripping it cannot change a hex value.
func parseNumber(s string) number {
	s = strings.ToLower(strings.ReplaceAll(s, "_", ""))
	s = strings.TrimRight(s, "uln")
	u, err := strconv.ParseUint(s, 0, 63)
	if err != nil {
		return number{}
	}
	return number{v: int64(u), ok: true}
}

// literal is one numeric literal in token order.
type literal struct {
	n         number
	line, col int
}

// literals lists the numeric literals of a token stream, folding a unary
// minus into the value (a signed Java byte table writes -14 for 0xf2).
func literals(toks []tok) []literal {
	var out []literal
	for i, t := range toks {
		if t.kind != kNumber {
			continue
		}
		l := literal{n: parseNumber(t.text), line: t.line, col: t.col}
		if l.n.ok && i > 0 && toks[i-1].kind == kPunct && toks[i-1].text == "-" && (i < 2 || startsOperand(toks[i-2]) || isCastEnd(toks, i-2)) {
			l.n.v = -l.n.v
		}
		out = append(out, l)
	}
	return out
}

// startsOperand reports whether a token before a minus makes the minus unary:
// an opening bracket, a comma, an operator.
func startsOperand(t tok) bool {
	if t.kind != kPunct {
		return false
	}
	switch t.text {
	case ")", "]", "}":
		return false
	}
	return true
}

// isCastEnd reports whether toks[i] closes a one-word parenthesis, as a C-style
// cast does: (byte) -14.
func isCastEnd(toks []tok, i int) bool {
	return i >= 2 && toks[i].text == ")" && toks[i].kind == kPunct && toks[i-1].kind == kIdent &&
		toks[i-2].kind == kPunct && toks[i-2].text == "("
}

// asByte folds a literal to a byte: 0..255, or a signed byte -128..-1.
func asByte(n number) (uint32, bool) {
	if !n.ok || n.v < -128 || n.v > 255 {
		return 0, false
	}
	return uint32(uint8(n.v)), true
}

// asWord folds a literal to a 32-bit word, signed or unsigned.
func asWord(n number) (uint32, bool) {
	if !n.ok || n.v < -(1<<31) || n.v > 1<<32-1 {
		return 0, false
	}
	return uint32(n.v), true
}

// table is a known constant sequence. anchor is how many leading entries a
// run may start at.
type table struct {
	name   string
	vals   []uint32
	anchor int
	fold   func(number) (uint32, bool)
}

var tables = map[string]table{
	"aes_sbox": {"aes_sbox", sbox32(), 9, asByte},   // a run inside the first 16 bytes
	"sha256_k": {"sha256_k", sha256K[:], 1, asWord}, // the first 8 words
	"md5_t":    {"md5_t", md5T[:], 1, asWord},       // the first 8 words
}

func sbox32() []uint32 {
	out := make([]uint32, len(aesSbox))
	for i, v := range aesSbox {
		out[i] = uint32(v)
	}
	return out
}

// tableHits judges every literal pattern of the rule against the file: one
// hit per table, at the first literal of the first run.
func tableHits(toks []tok, r *rules.Rule) []codescan.Hit {
	lits := literals(toks)
	var hits []codescan.Hit
	for i := range r.Patterns {
		p := &r.Patterns[i]
		if p.Literal == "sha1_k" {
			if at, ok := sha1Set(lits); ok {
				hits = append(hits, tableHit(r, p, at))
			}
			continue
		}
		t, ok := tables[p.Literal]
		if !ok {
			continue
		}
		if at, ok := findRun(lits, t); ok {
			hits = append(hits, tableHit(r, p, at))
		}
	}
	return hits
}

func tableHit(r *rules.Rule, p *rules.Pattern, at literal) codescan.Hit {
	return codescan.Hit{
		RuleID: r.ID, Line: at.line, Column: at.col, Algorithm: p.Algorithm,
		Statement: "constant-table:" + p.Literal,
	}
}

// findRun returns the first literal that starts minRun consecutive entries of
// the table.
func findRun(lits []literal, t table) (literal, bool) {
	for i := 0; i+minRun <= len(lits); i++ {
		for k := 0; k < t.anchor && k+minRun <= len(t.vals); k++ {
			if runMatches(lits[i:i+minRun], t, k) {
				return lits[i], true
			}
		}
	}
	return literal{}, false
}

func runMatches(run []literal, t table, from int) bool {
	for j, l := range run {
		if v, ok := t.fold(l.n); !ok || v != t.vals[from+j] {
			return false
		}
	}
	return true
}

// sha1Set reports whether all four SHA-1 round constants appear as literals,
// at the earliest of them. SHA-1 code names them one at a time rather than
// listing them in a row, so the run rule does not apply.
func sha1Set(lits []literal) (literal, bool) {
	first := map[uint32]literal{}
	for _, l := range lits {
		if v, ok := asWord(l.n); ok {
			if _, seen := first[v]; !seen {
				first[v] = l
			}
		}
	}
	var at literal
	for i, k := range sha1K {
		l, ok := first[k]
		if !ok {
			return literal{}, false
		}
		if i == 0 || l.line < at.line || (l.line == at.line && l.col < at.col) {
			at = l
		}
	}
	return at, true
}
