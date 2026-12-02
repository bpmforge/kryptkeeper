// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package homemade

import (
	"strings"

	"kryptkeeper/internal/codescan"
)

// maxCallTokens bounds how far a call's argument list is followed.
const maxCallTokens = 400

// exponentNames and modulusNames are the operand names that make a modular
// exponentiation textbook RSA: m^e mod n, c^d mod n. Compared in lower case.
var (
	exponentNames = map[string]bool{
		"e": true, "d": true, "exponent": true, "pubexp": true, "privexp": true,
		"privateexponent": true, "publicexponent": true,
	}
	modulusNames = map[string]bool{"n": true, "modulus": true}
)

// modPowNames are the library spellings of modular exponentiation, lower case:
// Java and JS modPow, C# ModPow, JS powMod.
var modPowNames = map[string]bool{"modpow": true, "powmod": true}

// rsaHits finds modular exponentiation whose operands are named like an RSA
// exponent and modulus.
func rsaHits(toks []tok, lang string) []codescan.Hit {
	var hits []codescan.Hit
	hasBig := lang != "go" || hasString(toks, `"math/big"`)
	for i, t := range toks {
		if t.kind != kIdent || i+1 >= len(toks) || toks[i+1].text != "(" || toks[i+1].kind != kPunct {
			continue
		}
		method := i > 0 && toks[i-1].kind == kPunct && (toks[i-1].text == "." || toks[i-1].text == "?.")
		var wantArgs func(n int) bool
		switch {
		case modPowNames[strings.ToLower(t.text)]:
			wantArgs = func(n int) bool { return n == 2 || n == 3 }
		case lang == "python" && t.text == "pow" && !method:
			wantArgs = func(n int) bool { return n == 3 }
		case lang == "go" && t.text == "Exp" && method && hasBig:
			wantArgs = func(n int) bool { return n == 3 }
		default:
			continue
		}
		args, end, ok := callArgs(toks, i+1)
		if !ok || !wantArgs(len(args)) {
			continue
		}
		names := make([]string, 0, 3)
		for _, a := range args {
			names = append(names, operandName(a))
		}
		// x.modPow(e, n) has the base as its receiver.
		if len(args) == 2 && method {
			names = append(names, receiverName(toks, i-1))
		}
		if !isTextbookRSA(names) {
			continue
		}
		hits = append(hits, codescan.Hit{
			RuleID: ruleRSA, Line: t.line, Column: t.col, Algorithm: "RSA",
			Statement: statement(toks[i:end]),
		})
	}
	return hits
}

func hasString(toks []tok, lit string) bool {
	for _, t := range toks {
		if t.kind == kString && t.text == lit {
			return true
		}
	}
	return false
}

// callArgs splits the argument list that opens at toks[open] into token
// groups. ok is false for an unbalanced or over-long list. end is the index
// after the closing parenthesis.
func callArgs(toks []tok, open int) (args [][]tok, end int, ok bool) {
	depth, start := 0, open+1
	for i := open; i < len(toks) && i-open < maxCallTokens; i++ {
		t := toks[i]
		if t.kind != kPunct {
			continue
		}
		switch t.text {
		case "(", "[", "{":
			depth++
		case ")", "]", "}":
			depth--
			if depth == 0 {
				if i > start {
					args = append(args, toks[start:i])
				}
				return args, i + 1, true
			}
		case ",":
			if depth == 1 {
				args = append(args, toks[start:i])
				start = i + 1
			}
		}
	}
	return nil, 0, false
}

// operandName is the name an argument is known by: the last identifier of a
// plain chain (e, self.e, priv.D), or a getter's name without get
// (key.getModulus()). Anything else has no name.
func operandName(a []tok) string {
	if len(a) >= 2 && a[0].kind == kIdent && a[1].kind == kPunct && a[1].text == "=" {
		a = a[2:] // keyword argument: mod=n
	}
	getter := false
	if n := len(a); n >= 3 && a[n-2].kind == kPunct && a[n-2].text == "(" && a[n-1].kind == kPunct && a[n-1].text == ")" {
		a, getter = a[:n-2], true
	}
	for i, t := range a {
		switch {
		case t.kind == kIdent:
		case t.kind == kPunct && (t.text == "." || t.text == "?.") && i > 0 && i < len(a)-1:
		default:
			return ""
		}
	}
	if len(a) == 0 {
		return ""
	}
	name := strings.ToLower(a[len(a)-1].text)
	if g, ok := strings.CutPrefix(name, "get"); getter && ok && g != "" {
		name = g
	}
	return name
}

// receiverName names the object a method is called on, from the dot at dot.
func receiverName(toks []tok, dot int) string {
	if dot > 0 && toks[dot-1].kind == kIdent {
		return strings.ToLower(toks[dot-1].text)
	}
	return ""
}

func isTextbookRSA(names []string) bool {
	for i, e := range names {
		if !exponentNames[e] {
			continue
		}
		for j, n := range names {
			if i != j && modulusNames[n] {
				return true
			}
		}
	}
	return false
}

// statement is the call reduced to its tokens, for the fingerprint only.
func statement(toks []tok) string {
	var b strings.Builder
	for _, t := range toks {
		b.WriteString(t.text)
	}
	return b.String()
}
