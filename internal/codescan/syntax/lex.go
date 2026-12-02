// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Token kinds.
const (
	TokIdent  = "ident"
	TokNumber = "number"
	TokString = "string"
	TokPunct  = "punct"
)

// Token is one lexeme. Value is the unescaped text of a string. Opaque marks a
// string whose value is not a constant (an interpolation or template with
// substitutions); its Value is the text up to the first substitution.
type Token struct {
	Kind        string
	Text, Value string
	Line, Col   int
	Start, End  uint32
	// BOL is true for the first token on a line.
	BOL    bool
	Opaque bool
}

var punct2 = []string{"=>", "->", "==", "!=", "<=", ">=", "+=", "-=", "*=", "/=", "%=", "&&", "||", "::", "?.", "<<", ">>"}

type lexer struct {
	src    []byte
	i      int
	line   int
	ls     int // offset of the current line start
	toks   []Token
	bol    bool
	python bool
	lang   string
}

// Lex splits source into tokens, skipping comments. It never panics and never
// fails: an unterminated string or comment ends at end of line or file. It
// reads Java, C#, JavaScript, TypeScript and Python.
func Lex(lang string, src []byte) []Token {
	l := &lexer{src: src, line: 1, bol: true, python: lang == "python", lang: lang}
	for l.i < len(src) {
		l.step()
	}
	return l.toks
}

func (l *lexer) at(k int) byte {
	if l.i+k < len(l.src) {
		return l.src[l.i+k]
	}
	return 0
}

func (l *lexer) newline() {
	l.line++
	l.ls = l.i
	l.bol = true
}

func (l *lexer) emit(t Token, start int) {
	t.Line, t.Col = l.line, start-l.ls+1
	t.Start, t.End = uint32(start), uint32(l.i)
	t.BOL = l.bol
	l.bol = false
	l.toks = append(l.toks, t)
}

func isIdentStart(r rune) bool { return r == '_' || r == '$' || unicode.IsLetter(r) }
func isIdentPart(r rune) bool  { return isIdentStart(r) || unicode.IsDigit(r) }

func (l *lexer) step() {
	c := l.src[l.i]
	switch {
	case c == '\n':
		l.i++
		l.newline()
	case c < ' ' || c == ' ' || c == 0x7f:
		l.i++
	case l.python && c == '#', !l.python && c == '/' && l.at(1) == '/':
		for l.i < len(l.src) && l.src[l.i] != '\n' {
			l.i++
		}
	case !l.python && c == '/' && l.at(1) == '*':
		l.i += 2
		for l.i < len(l.src) && !(l.src[l.i] == '*' && l.at(1) == '/') {
			l.i++
			if l.src[l.i-1] == '\n' {
				l.line++
				l.ls = l.i
			}
		}
		l.i = min(l.i+2, len(l.src))
	case c == '"' || c == '\'' || (c == '`' && !l.python):
		l.str(l.i, "", c)
	case c >= '0' && c <= '9' || (c == '.' && l.at(1) >= '0' && l.at(1) <= '9'):
		l.number()
	case c >= utf8.RuneSelf || c == '_' || c == '$' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z':
		l.ident()
	default:
		l.op()
	}
}

func (l *lexer) number() {
	s := l.i
	for l.i < len(l.src) {
		c := l.src[l.i]
		isExp := (c == '+' || c == '-') && l.i > s && (l.src[l.i-1] == 'e' || l.src[l.i-1] == 'E') && !(l.src[s] == '0' && s+1 < len(l.src) && (l.src[s+1] == 'x' || l.src[s+1] == 'X'))
		if c == '_' || c == '.' && l.at(1) != '.' || isExp || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' {
			l.i++
			continue
		}
		break
	}
	l.emit(Token{Kind: TokNumber, Text: string(l.src[s:l.i])}, s)
}

var strPrefixes = map[string]bool{"r": true, "b": true, "f": true, "u": true, "rb": true, "br": true, "fr": true, "rf": true, "@": true, "$": true, "$@": true, "@$": true}

func (l *lexer) ident() {
	s := l.i
	for l.i < len(l.src) {
		r, n := utf8.DecodeRune(l.src[l.i:])
		if !isIdentPart(r) {
			break
		}
		l.i += n
	}
	if l.i == s { // a byte that starts no rune: skip it
		l.i++
		return
	}
	word := string(l.src[s:l.i])
	if l.i < len(l.src) && (l.src[l.i] == '"' || l.src[l.i] == '\'') && l.python && strPrefixes[strings.ToLower(word)] {
		l.str(s, strings.ToLower(word), l.src[l.i])
		return
	}
	if word == "$" && !l.python && l.at(0) == '@' && l.at(1) == '"' { // C# $@"..."
		l.i++
		word = "$@"
	}
	if (word == "$" || word == "$@") && !l.python && l.at(0) == '"' {
		l.str(s, word, '"')
		return
	}
	l.emit(Token{Kind: TokIdent, Text: word}, s)
}

func (l *lexer) op() {
	s := l.i
	c := l.src[l.i]
	if (c == '@' || c == '$') && !l.python && (l.at(1) == '"' || (l.at(1) == '$' || l.at(1) == '@') && l.at(2) == '"') {
		// C# verbatim and interpolated strings.
		p := 1
		if l.at(1) == '$' || l.at(1) == '@' {
			p = 2
		}
		l.i += p
		l.str(s, string(l.src[s:s+p]), '"')
		return
	}
	for _, p := range punct2 {
		if strings.HasPrefix(string(l.src[l.i:min(l.i+2, len(l.src))]), p) {
			l.i += 2
			l.emit(Token{Kind: TokPunct, Text: p}, s)
			return
		}
	}
	l.i++
	l.emit(Token{Kind: TokPunct, Text: string(c)}, s)
}

// str lexes a string whose opening quote is at l.i; start is the token start
// (before any prefix), prefix is the lowercase prefix.
func (l *lexer) str(start int, prefix string, q byte) {
	line0, ls0, bol := l.line, l.ls, l.bol
	raw := strings.ContainsAny(prefix, "r@")
	interp := strings.ContainsAny(prefix, "f$")
	l.i++ // opening quote
	triple := false
	if l.at(0) == q && l.at(1) == q && q != '`' && (l.python || l.lang == "java") {
		triple, l.i = true, l.i+2
	}
	var b strings.Builder
	opaque := false
	cut := -1 // length of b at the first substitution
	for l.i < len(l.src) {
		c := l.src[l.i]
		switch {
		case c == q && (!triple || l.at(1) == q && l.at(2) == q):
			if !triple && strings.Contains(prefix, "@") && l.at(1) == q { // verbatim "" is a quote
				b.WriteByte(q)
				l.i += 2
				continue
			}
			l.i++
			if triple {
				l.i += 2
			}
			l.finishStr(start, line0, ls0, bol, b.String(), cut, opaque)
			return
		case c == '\n':
			if !triple && q != '`' && !strings.Contains(prefix, "@") && !strings.Contains(prefix, "$") {
				l.finishStr(start, line0, ls0, bol, b.String(), cut, opaque) // unterminated: ends at the line
				return
			}
			b.WriteByte(c)
			l.i++
			l.line++
			l.ls = l.i
		case c == '\\' && !raw && l.i+1 < len(l.src):
			e := l.src[l.i+1]
			l.i += 2
			switch e {
			case 'n':
				b.WriteByte('\n')
			case 't':
				b.WriteByte('\t')
			case 'r':
				b.WriteByte('\r')
			case '0':
				b.WriteByte(0)
			case '\n':
				l.line++
				l.ls = l.i
			default:
				b.WriteByte(e)
			}
		case interp && (c == '{' || c == '}') && l.at(1) == c: // an escaped brace
			b.WriteByte(c)
			l.i += 2
		case c == '{' && interp || c == '$' && q == '`' && l.at(1) == '{':
			if !opaque {
				cut = b.Len()
			}
			opaque = true
			b.WriteByte(c)
			l.i++
		default:
			b.WriteByte(c)
			l.i++
		}
	}
	l.finishStr(start, line0, ls0, bol, b.String(), cut, opaque)
}

func (l *lexer) finishStr(start, line0, ls0 int, bol bool, v string, cut int, opaque bool) {
	if opaque && cut >= 0 {
		v = v[:cut]
	}
	t := Token{Kind: TokString, Text: string(l.src[start:min(l.i, len(l.src))]), Value: v, Opaque: opaque}
	t.Line, t.Col = line0, start-ls0+1
	t.Start, t.End, t.BOL = uint32(start), uint32(l.i), bol
	l.bol = false
	l.toks = append(l.toks, t)
}
