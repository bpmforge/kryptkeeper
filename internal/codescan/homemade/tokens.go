// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package homemade

import (
	"go/scanner"
	"go/token"

	"kryptkeeper/internal/codescan/syntax"
)

// Token kinds.
const (
	kIdent = iota + 1
	kNumber
	kString
	kPunct
)

type tok struct {
	kind      int
	text      string
	line, col int
}

// tokenize reads source with the Go scanner for Go and the shared lexer for
// everything else. Both skip comments and keep a string as one token.
func tokenize(lang string, src []byte) []tok {
	if lang == "go" {
		return goTokens(src)
	}
	lx := syntax.Lex(lang, src)
	out := make([]tok, 0, len(lx))
	for _, t := range lx {
		k := kPunct
		switch t.Kind {
		case syntax.TokIdent:
			k = kIdent
		case syntax.TokNumber:
			k = kNumber
		case syntax.TokString:
			k = kString
		}
		out = append(out, tok{kind: k, text: t.Text, line: t.Line, col: t.Col})
	}
	return out
}

func goTokens(src []byte) []tok {
	fset := token.NewFileSet()
	file := fset.AddFile("", fset.Base(), len(src))
	var s scanner.Scanner
	s.Init(file, src, func(token.Position, string) {}, 0)
	var out []tok
	for {
		pos, t, lit := s.Scan()
		if t == token.EOF {
			return out
		}
		p := fset.Position(pos)
		x := tok{text: lit, line: p.Line, col: p.Column}
		switch {
		case t == token.IDENT:
			x.kind = kIdent
		case t == token.INT || t == token.FLOAT || t == token.IMAG:
			x.kind = kNumber
		case t == token.STRING || t == token.CHAR:
			x.kind = kString
		default:
			x.kind = kPunct
			x.text = t.String()
			if t == token.SEMICOLON {
				x.text = ";"
			}
		}
		out = append(out, x)
	}
}
