// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import "strings"

// The JavaScript, TypeScript and C# halves of the token adapter. They read
// what the tree adapters read, except where a shape needs the tree (a C#
// object initialiser, a destructured parameter, a generic type argument list).

func (f *tokFacts) str(i int) (string, bool) {
	if i < 0 || i >= len(f.toks) || f.toks[i].Kind != TokString || f.toks[i].Opaque {
		return "", false
	}
	return f.toks[i].Value, true
}

func (f *tokFacts) dot(i int) bool { return f.is(i, ".") || f.is(i, "?.") }

// webChain reads a chain starting at i: identifiers joined by "." or "?.",
// string subscripts, and for JavaScript a require('m') root. e is the index
// of its last token.
func (f *tokFacts) webChain(i int) (segs []string, e int, rooted bool) {
	t := f.toks[i]
	e = i
	segs = []string{t.Text}
	if f.js && t.Text == "require" && f.is(i+1, "(") && f.is(i+3, ")") {
		if m, ok := f.str(i + 2); ok {
			segs, e, rooted = []string{jsModule(m)}, i+3, true
		}
	}
	for {
		switch {
		case f.dot(e+1) && f.ident(e+2):
			segs = append(segs, f.toks[e+2].Text)
			e += 2
		case f.js && f.is(e+1, "[") && f.is(e+3, "]"):
			s, ok := f.str(e + 2)
			if !ok {
				return
			}
			segs = append(segs, s)
			e += 3
		default:
			return
		}
	}
}

func (f *tokFacts) webExpr(i int) int {
	t := f.toks[i]
	segs, e, rooted := f.webChain(i)
	path := strings.Join(segs, ".")
	next := e + 1
	headThis := notReceiver[segs[0]] || segs[0] == "base"
	switch {
	case f.is(next, "("):
		if !(rooted && len(segs) == 1) {
			f.webCallLike(i, e, path, rooted)
		}
	case len(segs) >= 2 && (f.is(next, "=") || f.cs && f.is(next, "+=")):
		end := next + 1
		for end < len(f.toks) && !f.is(end, ";") && !f.toks[end].BOL {
			end++
		}
		v := f.classify(f.toks[next+1 : end])
		f.add(t, Fact{Kind: FactField, Path: path, Value: &v, Args: []Arg{v}})
		if f.js && path == "process.env.NODE_TLS_REJECT_UNAUTHORIZED" && falsyArg(v) {
			f.add(t, Fact{Kind: FactCall, Path: SynthNodeTLSOff})
		}
		if f.cs && len(segs) == 2 && !headThis {
			f.add(t, Fact{Kind: FactCall, Path: segs[0] + ".set_" + segs[1], Args: []Arg{v}, Receiver: segs[0]})
		}
	case len(segs) >= 2 && !rooted && !headThis && !(f.js && f.is(next, "[")) && !f.declType(i) && !f.typePosition(i):
		f.add(t, Fact{Kind: FactConst, Path: path})
	}
	return e
}

func (f *tokFacts) webCallLike(i, e int, path string, rooted bool) {
	if f.js && path == "require" && !rooted || !strings.Contains(path, ".") && noCall[path] {
		return
	}
	prev := i - 1
	isNew := f.ident(prev) && f.toks[prev].Text == "new"
	if !isNew && f.webDecl(i, e, prev, path) {
		return
	}
	kind, at := FactCall, i
	if isNew {
		kind, at = FactNew, prev
	}
	fact := Fact{Kind: kind, Path: path, Args: f.args(e + 1)}
	if kind == FactCall && !rooted && strings.Count(path, ".") == 1 && !notReceiver[firstOf(path)] && firstOf(path) != "base" {
		fact.Receiver = firstOf(path)
	}
	if !f.operandOf(e) {
		fact.AssignTo = f.webAssignBefore(at)
	}
	f.add(f.toks[at], fact)
}

// operandOf reports whether the call whose name ends at e is an operand of an
// arithmetic or comparison expression, so what is stored is not its result.
func (f *tokFacts) operandOf(e int) bool {
	j := e + 1
	for j < len(f.toks) {
		cl := f.match(j)
		if !f.is(j, "(") || cl < 0 {
			return false
		}
		j = cl + 1
		for (f.is(j, ".") || f.is(j, "?.")) && f.ident(j+1) {
			j += 2
			if !f.is(j, "(") {
				break
			}
			cl = f.match(j)
			if cl < 0 {
				return false
			}
			j = cl + 1
		}
		break
	}
	if j >= len(f.toks) || f.toks[j].Kind != TokPunct {
		return false
	}
	switch f.toks[j].Text {
	case "*", "/", "%", "+", "-", "**", "<", ">", "<=", ">=", "==", "===", "!=", "!==", "&", "|", "^", "<<", ">>":
		return true
	}
	return false
}

var jsDeclPrev = map[string]bool{"function": true, "get": true, "set": true, "static": true, "async": true, "public": true,
	"private": true, "protected": true, "readonly": true, "abstract": true, "override": true}

// webDecl reports whether name( at i begins a declaration rather than a call.
func (f *tokFacts) webDecl(i, e, prev int, path string) bool {
	cl := f.match(e + 1)
	followed := cl >= 0 && (f.is(cl+1, "{") || f.cs && f.is(cl+1, "=>")) && !strings.Contains(path, ".") && !noCall[path]
	if f.js {
		return f.ident(prev) && jsDeclPrev[f.toks[prev].Text] || followed
	}
	return f.ident(prev) && !noCall[f.toks[prev].Text] || f.is(prev, ">") || f.is(prev, "]") || followed
}

// webAssignBefore names the variable, property or key a result is stored in.
func (f *tokFacts) webAssignBefore(at int) string {
	j := at - 1
	if f.js && f.ident(j) && f.toks[j].Text == "await" {
		j--
	}
	if f.cs && f.is(j, ")") { // a cast: key = (byte[])f()
		d := 0
		for ; j >= 0; j-- {
			if f.is(j, ")") {
				d++
			} else if f.is(j, "(") {
				if d--; d == 0 {
					break
				}
			}
		}
		if j < 0 {
			return ""
		}
		j--
	}
	switch {
	case f.is(j, "=") && f.ident(j-1):
		if f.lang == "typescript" {
			if n := f.tsAnnotated(j - 1); n != "" {
				return n
			}
		}
		return f.toks[j-1].Text
	case f.js && f.is(j, ":") && f.ident(j-1) && (f.is(j-2, "{") || f.is(j-2, ",")):
		return f.toks[j-1].Text
	}
	return ""
}

// tsAnnotated finds the name in `name: Type = value` when the token at k ends
// the type.
func (f *tokFacts) tsAnnotated(k int) string {
	for n := 0; k >= 0 && n < 10; k, n = k-1, n+1 {
		switch {
		case f.is(k, ":"):
			if f.ident(k - 1) {
				return f.toks[k-1].Text
			}
			return ""
		case f.ident(k):
			if s := f.toks[k].Text; s == "const" || s == "let" || s == "var" {
				return ""
			}
		case f.is(k, ".") || f.is(k, "<") || f.is(k, ">") || f.is(k, "[") || f.is(k, "]") || f.is(k, "|"):
		default:
			return ""
		}
	}
	return ""
}

// collectWebConsts finds `const NAME = literal` at the top level of a
// JavaScript file and `const` or `static readonly` fields of a C# file.
func (f *tokFacts) collectWebConsts() {
	depth := 0
	for i, t := range f.toks {
		if t.Kind == TokPunct {
			switch t.Text {
			case "{":
				depth++
			case "}":
				depth = max(depth-1, 0)
			}
		}
		if t.Kind != TokIdent || !f.is(i+1, "=") || i+2 >= len(f.toks) || f.dot(i-1) {
			continue
		}
		if f.js && depth != 0 || !f.declaredConst(i) {
			continue
		}
		end, d := i+2, 0
		for ; end < len(f.toks) && !(f.toks[end].BOL && end > i+2); end++ {
			if f.toks[end].Kind != TokPunct {
				continue
			}
			x := f.toks[end].Text
			if x == ";" || d == 0 && (x == "," || x == ")" || x == "}" || x == "]") {
				break
			}
			switch x {
			case "(", "[", "{":
				d++
			case ")", "]", "}":
				d--
			}
		}
		if a := f.classify(f.toks[i+2 : end]); a.IsConst() {
			f.setConst(t.Text, a, i)
		}
	}
}

// declaredConst looks back along the line for the const (and for C#, readonly)
// that makes the name at i a constant.
func (f *tokFacts) declaredConst(i int) bool {
	for j := i - 1; j >= 0; j-- {
		if f.is(j, ";") || f.is(j, "{") || f.is(j, "}") {
			return false
		}
		if f.ident(j) && (f.toks[j].Text == "const" || f.cs && f.toks[j].Text == "readonly") {
			return true
		}
		if f.toks[j].BOL {
			return false
		}
	}
	return false
}

// webBytes reads the constant byte strings of JavaScript (Buffer.from("k"),
// new Uint8Array(16), [1, 2]) and C# (new byte[16], "k".GetBytes()).
func (f *tokFacts) webBytes(p []Token) (Arg, bool) {
	if f.cs && len(p) >= 3 && p[0].Text == "new" && p[1].Text == "byte" {
		for k, t := range p {
			if t.Kind == TokPunct && t.Text == "{" {
				if p[len(p)-1].Text == "}" && allLiteralTokens(p[k+1:len(p)-1]) {
					return Arg{Kind: KindBytes}, true
				}
				return Arg{}, false
			}
		}
		return Arg{Kind: KindBytes}, true
	}
	if f.js && len(p) >= 3 && p[0].Text == "[" && p[len(p)-1].Text == "]" {
		n := 0
		for _, t := range p[1 : len(p)-1] {
			switch {
			case t.Kind == TokNumber && intArg(strings.ToLower(t.Text)).Kind == KindInt:
				n++
			case t.Kind == TokPunct && t.Text == ",":
			default:
				return Arg{}, false
			}
		}
		if n > 0 {
			return Arg{Kind: KindBytes}, true
		}
		return Arg{}, false
	}
	// A call that spans the whole expression: callee(args).
	if len(p) < 3 || p[len(p)-1].Text != ")" {
		return Arg{}, false
	}
	start, isNew := 0, false
	if p[0].Kind == TokIdent && p[0].Text == "new" {
		start, isNew = 1, true
	}
	k := start
	for k < len(p) && !(p[k].Kind == TokPunct && p[k].Text == "(") {
		k++
	}
	if k >= len(p)-1 || k == start {
		return Arg{}, false
	}
	d := 0
	for x := k; x < len(p); x++ {
		if p[x].Kind != TokPunct {
			continue
		}
		switch p[x].Text {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			if d--; d == 0 && x != len(p)-1 {
				return Arg{}, false
			}
		}
	}
	callee, ok := chainOf(p[start:k])
	if !ok {
		return Arg{}, false
	}
	switch {
	case f.js && (isNew && jsBytesNew(callee) || !isNew && jsBytesFn[callee]), f.cs && !isNew && csBytesFn[lastSeg(callee)]:
	default:
		return Arg{}, false
	}
	parts := splitTop(p[k+1 : len(p)-1])
	if len(parts) == 0 {
		return Arg{}, false
	}
	a := f.classify(parts[0])
	if a.Kind == KindString || a.Kind == KindBytes || a.Kind == KindInt && f.js {
		return Arg{Kind: KindBytes, Text: a.Text}, true
	}
	return Arg{}, false
}

// splitTop cuts a token slice at top-level commas.
func splitTop(p []Token) [][]Token {
	var out [][]Token
	d, from := 0, 0
	for i, t := range p {
		if t.Kind != TokPunct {
			continue
		}
		switch t.Text {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			d--
		case ",":
			if d == 0 {
				out = append(out, p[from:i])
				from = i + 1
			}
		}
	}
	if from < len(p) {
		out = append(out, p[from:])
	}
	return out
}

// jsPair emits `{}.key` for an `key: value` pair of an object literal when i
// is the key token.
func (f *tokFacts) jsPair(i int) {
	t := f.toks[i]
	if !f.is(i+1, ":") || !(f.is(i-1, "{") || f.is(i-1, ",")) || len(f.braces) == 0 || f.braces[len(f.braces)-1].pat {
		return
	}
	key := t.Text
	if t.Kind == TokString {
		if t.Opaque {
			return
		}
		key = t.Value
	}
	end, d := i+2, 0
loop:
	for ; end < len(f.toks) && end-i < 200; end++ {
		if f.toks[end].Kind != TokPunct {
			continue
		}
		switch f.toks[end].Text {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			if d == 0 {
				break loop
			}
			d--
		case ",":
			if d == 0 {
				break loop
			}
		}
	}
	if end >= len(f.toks) || end-i >= 200 && !f.is(end, ",") && !f.is(end, "}") {
		return
	}
	v := f.classify(f.toks[i+2 : end])
	if v.Kind == KindOther || v.Kind == KindLambda {
		return
	}
	f.add(t, Fact{Kind: FactField, Path: "{}." + key, Value: &v, Args: []Arg{v}})
}

// jsImport reads an import statement that starts at i and returns the index of
// its last token.
func (f *tokFacts) jsImport(i int) int {
	t := f.toks[i]
	j := i + 1
	if m, ok := f.str(j); ok { // import 'm'
		f.add(t, Fact{Kind: FactImport, Path: jsModule(m)})
		return j
	}
	if f.ident(j) && f.toks[j].Text == "type" && (f.is(j+1, "{") || f.is(j+1, "*") || f.ident(j+1) && f.toks[j+1].Text != "from") {
		j++
	}
	if f.ident(j) && f.is(j+1, "=") && f.ident(j+2) && f.toks[j+2].Text == "require" && f.is(j+3, "(") && f.is(j+5, ")") {
		if m, ok := f.str(j + 4); ok { // import x = require('m')
			f.add(t, Fact{Kind: FactImport, Path: jsModule(m), Alias: f.toks[j].Text})
			return j + 5
		}
	}
	type spec struct{ name, alias string }
	var def, ns string
	var named []spec
	for ; j < len(f.toks); j++ {
		switch {
		case f.ident(j) && f.toks[j].Text == "from" && j+1 < len(f.toks) && f.toks[j+1].Kind == TokString:
			m, _ := f.str(j + 1)
			mod := jsModule(m)
			if def != "" {
				f.add(t, Fact{Kind: FactImport, Path: mod, Alias: def})
			}
			if ns != "" {
				f.add(t, Fact{Kind: FactImport, Path: mod, Alias: ns})
			}
			for _, s := range named {
				p := mod + "." + s.name
				if s.name == "default" {
					p = mod
				}
				f.add(t, Fact{Kind: FactImport, Path: p, Alias: s.alias})
			}
			return j + 1
		case f.is(j, "*") && f.ident(j+1) && f.toks[j+1].Text == "as" && f.ident(j+2):
			ns = f.toks[j+2].Text
			j += 2
		case f.is(j, "{"):
			cl := f.match(j)
			if cl < 0 {
				return j
			}
			for _, part := range splitTop(f.toks[j+1 : cl]) {
				if len(part) > 0 && part[0].Kind == TokIdent && part[0].Text == "type" && len(part) > 1 && part[1].Kind == TokIdent && part[1].Text != "as" {
					part = part[1:]
				}
				switch {
				case len(part) == 1 && part[0].Kind == TokIdent:
					named = append(named, spec{part[0].Text, part[0].Text})
				case len(part) == 3 && part[0].Kind == TokIdent && part[1].Text == "as" && part[2].Kind == TokIdent:
					named = append(named, spec{part[0].Text, part[2].Text})
				}
			}
			j = cl
		case f.ident(j) && def == "" && ns == "":
			def = f.toks[j].Text
		case f.is(j, ",") || f.ident(j):
		default:
			return j
		}
		if f.toks[j].Line > t.Line+30 {
			return j
		}
	}
	return j
}

// jsRequireDecl reads `const x = require('m')`, `const {a, b: c} = require('m')`
// and `const f = require('m').f` after a const, let or var at i.
func (f *tokFacts) jsRequireDecl(i int) {
	j := i + 1
	name := j
	var pat []Token
	switch {
	case f.ident(j):
		j++
		if f.lang == "typescript" && f.is(j, ":") { // const x: T = require(...)
			for j < len(f.toks) && !f.is(j, "=") && !f.is(j, ";") && !f.toks[j].BOL {
				j++
			}
		}
	case f.is(j, "{"):
		cl := f.match(j)
		if cl < 0 {
			return
		}
		pat = f.toks[j+1 : cl]
		j = cl + 1
	default:
		return
	}
	if !f.is(j, "=") || !f.ident(j+1) || f.toks[j+1].Text != "require" {
		return
	}
	segs, _, rooted := f.webChain(j + 1)
	if !rooted {
		return
	}
	base := strings.Join(segs, ".")
	if pat == nil {
		f.add(f.toks[name], Fact{Kind: FactImport, Path: base, Alias: f.toks[name].Text})
		return
	}
	for _, part := range splitTop(pat) {
		switch {
		case len(part) == 1 && part[0].Kind == TokIdent:
			f.add(f.toks[name], Fact{Kind: FactImport, Path: base + "." + part[0].Text, Alias: part[0].Text})
		case len(part) == 3 && part[0].Kind == TokIdent && part[1].Text == ":" && part[2].Kind == TokIdent:
			f.add(f.toks[name], Fact{Kind: FactImport, Path: base + "." + part[0].Text, Alias: part[2].Text})
		}
	}
}

// csUsing reads a using directive; it reports whether i began one.
func (f *tokFacts) csUsing(i int) bool {
	t := f.toks[i]
	j := i
	if t.Text == "global" {
		if !f.ident(j+1) || f.toks[j+1].Text != "using" {
			return false
		}
		j++
	}
	j++
	if f.ident(j) && f.toks[j].Text == "static" {
		return f.ident(j + 1) // not an import; skip the statement
	}
	alias := ""
	if f.ident(j) && f.is(j+1, "=") {
		alias, j = f.toks[j].Text, j+2
	}
	var b strings.Builder
	for k := j; ; k++ {
		switch {
		case k == j && f.ident(k), f.dot(k) && f.ident(k+1), f.ident(k) && f.dot(k-1):
			b.WriteString(f.toks[k].Text)
		case f.is(k, ";") && b.Len() > 0:
			if alias != "" {
				f.add(t, Fact{Kind: FactImport, Path: b.String(), Alias: alias})
			} else {
				f.add(t, Fact{Kind: FactImport, Path: b.String() + ".*"})
			}
			return true
		default:
			return false
		}
	}
}

// csLambda reads `(a, b, c, d) => true` and `=> { return true; }` at the =>
// token i: the callback that accepts every certificate.
func (f *tokFacts) csLambda(i int) {
	body := i + 1
	switch {
	case f.ident(body) && f.toks[body].Text == "true" && (f.is(body+1, ")") || f.is(body+1, ";") || f.is(body+1, ",")):
	case f.is(body, "{") && f.ident(body+1) && f.toks[body+1].Text == "return" && f.ident(body+2) && f.toks[body+2].Text == "true" && f.is(body+3, ";") && f.is(body+4, "}"):
	default:
		return
	}
	if !f.is(i-1, ")") {
		return
	}
	d, start := 0, -1
	for k := i - 1; k >= 0; k-- {
		if f.is(k, ")") {
			d++
		} else if f.is(k, "(") {
			if d--; d == 0 {
				start = k
				break
			}
		}
	}
	if start < 0 || len(splitTop(f.toks[start+1:i-1])) != 4 {
		return
	}
	f.add(f.toks[start], Fact{Kind: FactCall, Path: SynthTrustAllCallback})
}

// csDelegate reads `delegate [(params)] { return true; }` used as a value.
func (f *tokFacts) csDelegate(i int) {
	if !(f.is(i-1, "=") || f.is(i-1, "+=") || f.is(i-1, "(") || f.is(i-1, ",")) {
		return
	}
	j := i + 1
	n := 4
	if f.is(j, "(") {
		cl := f.match(j)
		if cl < 0 {
			return
		}
		n = len(splitTop(f.toks[j+1 : cl]))
		j = cl + 1
	}
	if n == 4 && f.is(j, "{") && f.ident(j+1) && f.toks[j+1].Text == "return" && f.ident(j+2) && f.toks[j+2].Text == "true" && f.is(j+3, ";") && f.is(j+4, "}") {
		f.add(f.toks[i], Fact{Kind: FactCall, Path: SynthTrustAllCallback})
	}
}

// patternBrace reports whether the { at i opens a destructuring pattern:
// its closing brace is followed by =.
func (f *tokFacts) patternBrace(i int) bool {
	cl := f.match(i)
	return cl >= 0 && f.is(cl+1, "=")
}
