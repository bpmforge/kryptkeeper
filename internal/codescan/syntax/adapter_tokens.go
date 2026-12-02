// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"regexp"
	"strings"
)

// noCall are words that look like a call when followed by "(".
var noCall = map[string]bool{
	"if": true, "for": true, "while": true, "switch": true, "catch": true, "synchronized": true, "try": true,
	"return": true, "throw": true, "elif": true, "except": true, "with": true, "assert": true, "lambda": true,
	"not": true, "and": true, "or": true, "in": true, "is": true, "await": true, "yield": true, "else": true,
	"print": true, "del": true, "def": true, "class": true, "case": true, "do": true, "new": true,
	"function": true, "typeof": true, "of": true, "delete": true, "instanceof": true,
	"async": true, "foreach": true, "lock": true, "using": true, "fixed": true, "sizeof": true, "checked": true, "unchecked": true,
}

var notReceiver = map[string]bool{"this": true, "super": true, "self": true, "cls": true}

var constNameRE = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

// tokFacts holds the state of one pass over a token stream.
type tokFacts struct {
	lang   string
	python bool
	js, cs bool
	toks   []Token
	src    []byte
	facts  []Fact
	consts map[string][]scopedConst
	// encl and closeEnd are the brace table behind enclosing.
	encl     []int32
	closeEnd map[int32]uint32
	// pend are facts waiting for their statement to end.
	pend      []int
	stmtStart uint32
	depth     int // bracket depth, for Python logical lines
	// scopes is the stack of enclosing named classes and functions.
	scopes []tokScope
	braces []tokScope
}

type tokScope struct {
	name   string
	col    int  // Python: indentation of the def/class line
	scoped bool // Java: braces that open a named class or method
	pat    bool // JavaScript: a destructuring pattern, whose keys are not values
}

// FromTokens reads facts from a token stream: the fallback for a file the
// parser could not finish. It sees only what the tokens show, so it finds
// calls, constructors, imports, dotted values and field assignments, not
// types.
func FromTokens(lang string, toks []Token, src []byte) []Fact {
	f := &tokFacts{lang: lang, python: lang == "python", js: lang == "javascript" || lang == "typescript", cs: lang == "csharp",
		toks: toks, src: src, consts: map[string][]scopedConst{}}
	f.collectConsts()
	f.run()
	return f.facts
}

func (f *tokFacts) is(i int, text string) bool {
	return i >= 0 && i < len(f.toks) && f.toks[i].Kind == TokPunct && f.toks[i].Text == text
}

func (f *tokFacts) ident(i int) bool {
	return i >= 0 && i < len(f.toks) && f.toks[i].Kind == TokIdent
}

// match returns the index of the bracket that closes the one at i, or -1.
func (f *tokFacts) match(i int) int {
	d := 0
	for j := i; j < len(f.toks); j++ {
		if f.toks[j].Kind != TokPunct {
			continue
		}
		switch f.toks[j].Text {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			if d--; d == 0 {
				return j
			}
		}
	}
	return -1
}

// split cuts the tokens between open and close at top-level commas.
func (f *tokFacts) split(open, close int) [][]Token {
	var out [][]Token
	d, from := 0, open+1
	for j := open + 1; j < close; j++ {
		if f.toks[j].Kind != TokPunct {
			continue
		}
		switch f.toks[j].Text {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			d--
		case ",":
			if d == 0 {
				out = append(out, f.toks[from:j])
				from = j + 1
			}
		}
	}
	if from < close {
		out = append(out, f.toks[from:close])
	}
	return out
}

func (f *tokFacts) args(open int) []Arg {
	if !f.is(open, "(") {
		return nil
	}
	cl := f.match(open)
	if cl < 0 {
		return nil
	}
	var out []Arg
	for _, part := range f.split(open, cl) {
		name := ""
		if f.python && len(part) >= 3 && part[0].Kind == TokIdent && part[1].Kind == TokPunct && part[1].Text == "=" {
			name, part = part[0].Text, part[2:]
		}
		a := f.classify(part)
		a.Name = name
		out = append(out, a)
	}
	return out
}

func isNumber(s string) bool { return s != "" && s[0] >= '0' && s[0] <= '9' }

// classify reads one argument expression.
func (f *tokFacts) classify(p []Token) Arg {
	if len(p) == 0 {
		return Arg{Kind: KindOther}
	}
	allStrings := true
	for _, t := range p {
		allStrings = allStrings && t.Kind == TokString && !t.Opaque
	}
	switch {
	case allStrings:
		var b strings.Builder
		for _, t := range p {
			b.WriteString(t.Value)
		}
		return Arg{Kind: KindString, Text: b.String()}
	case len(p) == 1 && p[0].Kind == TokNumber:
		return intArg(strings.ToLower(p[0].Text))
	case len(p) == 2 && p[0].Text == "-" && p[1].Kind == TokNumber:
		if v := intArg(strings.ToLower(p[1].Text)); v.Kind == KindInt {
			return Arg{Kind: KindInt, Text: "-" + v.Text}
		}
	case len(p) == 1 && p[0].Kind == TokIdent:
		switch p[0].Text {
		case "true", "false", "True", "False":
			return Arg{Kind: KindBool, Text: p[0].Text}
		case "null", "None":
			return Arg{Kind: KindNull, Text: p[0].Text}
		}
	}
	if p[0].Kind == TokIdent && (p[0].Text == "lambda" || f.js && p[0].Text == "function" || f.cs && p[0].Text == "delegate") {
		return Arg{Kind: KindLambda}
	}
	d := 0
	for _, t := range p {
		if t.Kind != TokPunct {
			continue
		}
		switch t.Text {
		case "(", "[", "{":
			d++
		case ")", "]", "}":
			d--
		case "->", "=>":
			if d == 0 {
				return Arg{Kind: KindLambda}
			}
		}
	}
	if len(p)%2 == 1 && !f.python { // "a" + "b"
		var b strings.Builder
		ok := true
		for i, t := range p {
			if i%2 == 0 && t.Kind == TokString && !t.Opaque {
				b.WriteString(t.Value)
			} else if !(i%2 == 1 && t.Kind == TokPunct && t.Text == "+") {
				ok = false
				break
			}
		}
		if ok {
			return Arg{Kind: KindString, Text: b.String()}
		}
	}
	if c, ok := chainOf(p); ok {
		return f.resolve(Arg{Kind: KindIdent, Text: c}, p[0].Start)
	}
	if f.js || f.cs {
		if a, ok := f.webBytes(p); ok {
			return a
		}
	}
	if f.lang == "java" {
		if len(p) >= 3 && p[0].Text == "new" && p[1].Text == "byte" {
			return Arg{Kind: KindBytes}
		}
		if len(p) >= 4 && p[0].Kind == TokString && !p[0].Opaque && p[1].Text == "." && p[2].Text == "getBytes" {
			return Arg{Kind: KindBytes, Text: p[0].Value}
		}
		if len(p) >= 2 && p[0].Text == "{" && p[len(p)-1].Text == "}" && allLiteralTokens(p[1:len(p)-1]) {
			return Arg{Kind: KindBytes}
		}
	}
	return Arg{Kind: KindOther}
}

func allLiteralTokens(p []Token) bool {
	for _, t := range p {
		if t.Kind == TokPunct && t.Text == "," || t.Kind == TokNumber || t.Kind == TokString && !t.Opaque {
			continue
		}
		return false
	}
	return true
}

// resolve substitutes a same-file constant for a bare identifier used at byte
// offset at: the innermost declaration whose braces hold the use.
func (f *tokFacts) resolve(a Arg, at uint32) Arg {
	if a.Kind != KindIdent {
		return a
	}
	best, found := scopedConst{}, false
	for _, c := range f.consts[a.Text] {
		if at >= c.from && at < c.to && (!found || c.to-c.from < best.to-best.from) {
			best, found = c, true
		}
	}
	if !found {
		return a
	}
	c := best.arg
	if c.Kind == KindBytes {
		c.Ref = a.Text
	}
	return c
}

// enclosing gives, for token i, the byte range of the innermost {...} that
// holds it; the whole file outside any. Only Java scopes its constants. The
// brace table is built once, in one pass.
func (f *tokFacts) enclosing(i int) (uint32, uint32) {
	if f.encl == nil {
		f.encl = make([]int32, len(f.toks))
		f.closeEnd = map[int32]uint32{}
		var stack []int32
		for j := range f.toks {
			if f.is(j, "}") && len(stack) > 0 {
				f.closeEnd[stack[len(stack)-1]] = f.toks[j].Start + 1
				stack = stack[:len(stack)-1]
			}
			f.encl[j] = -1
			if len(stack) > 0 {
				f.encl[j] = stack[len(stack)-1]
			}
			if f.is(j, "{") {
				stack = append(stack, int32(j))
			}
		}
	}
	o := f.encl[i]
	if o < 0 {
		return 0, ^uint32(0)
	}
	end, ok := f.closeEnd[o]
	if !ok {
		end = ^uint32(0)
	}
	return f.toks[o].Start, end
}

func (f *tokFacts) setConst(name string, a Arg, tok int) {
	sc := scopedConst{arg: a, to: ^uint32(0)}
	if f.lang == "java" {
		sc.from, sc.to = f.enclosing(tok)
	}
	f.consts[name] = append(f.consts[name], sc)
}

// chainOf reads Ident(.Ident)* and nothing else.
func chainOf(p []Token) (string, bool) {
	if len(p) == 0 || len(p)%2 == 0 {
		return "", false
	}
	var b strings.Builder
	for i, t := range p {
		if i%2 == 0 && t.Kind == TokIdent {
			b.WriteString(t.Text)
		} else if i%2 == 1 && t.Kind == TokPunct && t.Text == "." {
			b.WriteByte('.')
		} else {
			return "", false
		}
	}
	return b.String(), true
}

// collectConsts finds `NAME = literal` for Python module constants and
// `final ... NAME = literal;` for Java.
func (f *tokFacts) collectConsts() {
	if f.js || f.cs {
		f.collectWebConsts()
		return
	}
	for i := 1; i+2 < len(f.toks); i++ {
		t := f.toks[i]
		if t.Kind != TokIdent || !f.is(i+1, "=") {
			continue
		}
		end := i + 2
		if f.is(end, "{") {
			// An array initialiser holds commas, so stop at its closing brace.
			for depth := 0; end < len(f.toks); end++ {
				if f.is(end, "{") {
					depth++
				} else if f.is(end, "}") {
					if depth--; depth == 0 {
						end++
						break
					}
				}
			}
		} else {
			for end < len(f.toks) && !f.is(end, ";") && !(f.toks[end].BOL) && !f.is(end, ",") {
				end++
			}
		}
		ok := false
		if f.python {
			ok = f.toks[i].BOL && f.toks[i].Col == 1 && constNameRE.MatchString(t.Text)
		} else {
			for j := i - 1; j >= 0 && !f.is(j, ";") && !f.is(j, "{") && !f.is(j, "}"); j-- {
				ok = ok || f.toks[j].Kind == TokIdent && f.toks[j].Text == "final"
			}
		}
		if !ok {
			continue
		}
		if a := f.classify(f.toks[i+2 : end]); a.IsConst() {
			f.setConst(t.Text, a, i)
		}
	}
}

func (f *tokFacts) function() string {
	var parts []string
	for _, s := range f.scopes {
		parts = append(parts, s.name)
	}
	return strings.Join(parts, ".")
}

func (f *tokFacts) add(t Token, fact Fact) {
	fact.Line, fact.Col, fact.Function = t.Line, t.Col, f.function()
	if len(f.pend) == 0 {
		f.stmtStart = t.Start
	}
	f.pend = append(f.pend, len(f.facts))
	f.facts = append(f.facts, fact)
}

// endStmt closes the statement: its facts take the span from where it began.
func (f *tokFacts) endStmt(end uint32) {
	for _, k := range f.pend {
		f.facts[k].Stmt = [2]uint32{f.stmtStart, min(end, f.stmtStart+maxStmtBytes)}
	}
	f.pend = f.pend[:0]
}

func (f *tokFacts) run() {
	for i := 0; i < len(f.toks); i++ {
		t := f.toks[i]
		f.boundary(i, t)
		if t.Kind == TokPunct && t.Text == "->" && f.lang == "java" {
			f.lambdaVerifier(i)
		}
		if f.cs && t.Kind == TokPunct && t.Text == "=>" {
			f.csLambda(i)
		}
		if f.js && (t.Kind == TokIdent || t.Kind == TokString) {
			f.jsPair(i)
		}
		if t.Kind != TokIdent || f.is(i-1, ".") || f.is(i-1, "?.") {
			continue
		}
		switch {
		case f.lang == "java" && t.Text == "import" && f.stmtHead(i):
			i = f.javaImport(i)
		case f.lang == "java" && t.Text == "package" && f.stmtHead(i):
			f.packageName(i)
			i = f.skipTo(i, ";")
		case f.cs && t.Text == "namespace" && f.stmtHead(i):
			i = f.packageName(i)
		case f.js && t.Text == "import" && (f.stmtHead(i) || t.BOL) && !f.is(i+1, "(") && !f.is(i+1, "."):
			i = f.jsImport(i)
		case f.js && (t.Text == "const" || t.Text == "let" || t.Text == "var"):
			f.jsRequireDecl(i)
		case f.cs && (t.Text == "using" || t.Text == "global") && (f.stmtHead(i) || t.BOL) && f.csUsing(i):
			i = f.skipTo(i, ";")
		case f.cs && t.Text == "delegate":
			f.csDelegate(i)
		case f.python && (t.Text == "import" || t.Text == "from") && t.BOL && f.depth == 0:
			i = f.pyImport(i)
		default:
			i = f.expr(i)
		}
	}
	if n := len(f.toks); n > 0 {
		f.endStmt(f.toks[n-1].End)
	}
}

// packageName reads the dotted name after the package or namespace keyword at
// i and records it. It returns the index of the last token of the name, so the
// block that follows is read as usual.
func (f *tokFacts) packageName(i int) int {
	j := i + 1
	if !f.ident(j) {
		return i
	}
	var b strings.Builder
	b.WriteString(f.toks[j].Text)
	for f.is(j+1, ".") && f.ident(j+2) {
		b.WriteString("." + f.toks[j+2].Text)
		j += 2
	}
	f.add(f.toks[i], Fact{Kind: FactPackage, Path: b.String()})
	return j
}

// stmtHead reports whether token i begins a statement.
func (f *tokFacts) stmtHead(i int) bool {
	return i == 0 || f.is(i-1, ";") || f.is(i-1, "{") || f.is(i-1, "}")
}

func (f *tokFacts) skipTo(i int, text string) int {
	for i < len(f.toks) && !f.is(i, text) {
		i++
	}
	return i
}

// boundary updates statement and scope state as token i is reached.
func (f *tokFacts) boundary(i int, t Token) {
	if f.python {
		if t.BOL && f.depth == 0 {
			if i > 0 {
				f.endStmt(f.toks[i-1].End)
			}
			for len(f.scopes) > 0 && f.scopes[len(f.scopes)-1].col >= t.Col {
				f.scopes = f.scopes[:len(f.scopes)-1]
			}
			f.pyScope(i)
		}
		if t.Kind == TokPunct {
			switch t.Text {
			case "(", "[", "{":
				f.depth++
			case ")", "]", "}":
				f.depth = max(f.depth-1, 0)
			}
		}
		return
	}
	if t.Kind != TokPunct {
		return
	}
	switch t.Text {
	case ";":
		f.endStmt(t.End)
	case "{":
		if i > 0 {
			f.endStmt(f.toks[i-1].End)
		}
		bs := f.openBrace(i)
		bs.pat = f.js && f.patternBrace(i)
		f.braces = append(f.braces, bs)
		if s := f.braces[len(f.braces)-1]; s.scoped {
			f.scopes = append(f.scopes, s)
		}
	case "}":
		if i > 0 {
			f.endStmt(f.toks[i-1].End)
		}
		if n := len(f.braces); n > 0 {
			if f.braces[n-1].scoped && len(f.scopes) > 0 {
				f.scopes = f.scopes[:len(f.scopes)-1]
			}
			f.braces = f.braces[:n-1]
		}
	}
}

// pyScope pushes a def or class that starts at token i.
func (f *tokFacts) pyScope(i int) {
	j := i
	if f.toks[j].Kind == TokIdent && f.toks[j].Text == "async" {
		j++
	}
	if j+1 < len(f.toks) && f.toks[j].Kind == TokIdent && (f.toks[j].Text == "def" || f.toks[j].Text == "class") && f.ident(j+1) {
		f.scopes = append(f.scopes, tokScope{name: f.toks[j+1].Text, col: f.toks[i].Col})
	}
}

// openBrace classifies the "{" at i from the tokens before it: a class, a
// method (a header ending in a parameter list) or a plain block.
func (f *tokFacts) openBrace(i int) tokScope {
	start := i
	for start > 0 && !f.is(start-1, ";") && !f.is(start-1, "{") && !f.is(start-1, "}") {
		start--
	}
	for j := start; j < i; j++ {
		if f.toks[j].Kind != TokIdent {
			continue
		}
		switch f.toks[j].Text {
		case "new":
			return tokScope{}
		case "class", "interface", "enum", "record", "struct":
			if f.ident(j+1) && (f.toks[j].Text != "struct" || f.cs) {
				return tokScope{name: f.toks[j+1].Text, scoped: true}
			}
		}
	}
	j := i - 1
	for j > start && !f.is(j, ")") { // skip "throws A, B"
		j--
	}
	if f.is(j, ")") {
		d := 0
		for k := j; k >= start; k-- {
			if f.is(k, ")") {
				d++
			} else if f.is(k, "(") {
				if d--; d == 0 {
					if k > start && f.ident(k-1) && !noCall[f.toks[k-1].Text] && f.toks[k-1].Text != "new" {
						return tokScope{name: f.toks[k-1].Text, scoped: true}
					}
					break
				}
			}
		}
	}
	return tokScope{}
}

func (f *tokFacts) javaImport(i int) int {
	t := f.toks[i]
	j := i + 1
	if f.ident(j) && f.toks[j].Text == "static" {
		j++
	}
	var b strings.Builder
	star := false
	for ; j < len(f.toks) && !f.is(j, ";"); j++ {
		switch {
		case f.toks[j].Kind == TokIdent:
			b.WriteString(f.toks[j].Text)
		case f.is(j, "."):
			b.WriteByte('.')
		case f.is(j, "*"):
			star = true
			b.Reset()
			for k := i + 1; k < j; k++ {
				if f.toks[k].Text != "static" {
					b.WriteString(f.toks[k].Text)
				}
			}
			b.WriteString("*")
		}
	}
	p := strings.TrimSuffix(b.String(), ".")
	if p == "" {
		return j
	}
	fact := Fact{Kind: FactImport, Path: p}
	if !star {
		fact.Alias = lastSeg(p)
	}
	f.add(t, fact)
	return j
}

// pyImport reads an import or from-import logical line.
func (f *tokFacts) pyImport(i int) int {
	t := f.toks[i]
	end, d := i+1, 0
	for end < len(f.toks) && (d > 0 || !f.toks[end].BOL) {
		if f.toks[end].Kind == TokPunct {
			switch f.toks[end].Text {
			case "(":
				d++
			case ")":
				d--
			}
		}
		end++
	}
	body := f.toks[i+1 : end]
	if t.Text == "import" {
		for _, part := range splitCommas(body) {
			p, al := pyDotted(part)
			if p != "" {
				f.add(t, Fact{Kind: FactImport, Path: p, Alias: al})
			}
		}
		return end - 1
	}
	k := 0
	var mod strings.Builder
	for k < len(body) && !(body[k].Kind == TokIdent && body[k].Text == "import") {
		mod.WriteString(body[k].Text)
		k++
	}
	m := mod.String()
	for _, part := range splitCommas(stripParens(body[min(k+1, len(body)):])) {
		if len(part) == 1 && part[0].Text == "*" {
			f.add(t, Fact{Kind: FactImport, Path: m + ".*"})
			continue
		}
		p, al := pyDotted(part)
		if p != "" {
			if al == "" {
				al = lastSeg(p)
			}
			f.add(t, Fact{Kind: FactImport, Path: m + "." + p, Alias: al})
		}
	}
	return end - 1
}

func stripParens(p []Token) []Token {
	if len(p) >= 2 && p[0].Text == "(" && p[len(p)-1].Text == ")" {
		return p[1 : len(p)-1]
	}
	return p
}

func splitCommas(p []Token) [][]Token {
	var out [][]Token
	from := 0
	for i, t := range p {
		if t.Kind == TokPunct && t.Text == "," {
			out = append(out, p[from:i])
			from = i + 1
		}
	}
	return append(out, p[from:])
}

// pyDotted reads "a.b [as x]".
func pyDotted(p []Token) (path, alias string) {
	var b strings.Builder
	for i, t := range p {
		if t.Kind == TokIdent && t.Text == "as" && i+1 < len(p) {
			return b.String(), p[i+1].Text
		}
		b.WriteString(t.Text)
	}
	return b.String(), ""
}

// expr reads the chain that starts at i and returns the index of its last
// token. Arguments are not skipped: the calls inside them are found as the
// scan continues.
func (f *tokFacts) expr(i int) int {
	if f.js || f.cs {
		return f.webExpr(i)
	}
	t := f.toks[i]
	e := i
	for f.is(e+1, ".") && f.ident(e+2) {
		e += 2
	}
	var segs []string
	for j := i; j <= e; j += 2 {
		segs = append(segs, f.toks[j].Text)
	}
	path := strings.Join(segs, ".")
	next := e + 1
	switch {
	case f.is(next, "("):
		f.callLike(i, e, path, t)
	case len(segs) >= 2 && f.is(next, "="):
		end := next + 1
		for end < len(f.toks) && !f.is(end, ";") && !f.toks[end].BOL {
			end++
		}
		v := f.classify(f.toks[next+1 : end])
		f.add(t, Fact{Kind: FactField, Path: path, Value: &v})
	case len(segs) >= 2 && !f.declType(i) && !f.typePosition(i):
		f.add(t, Fact{Kind: FactConst, Path: path})
	}
	return e
}

// declType reports whether the chain at i is the type of a declaration
// (`java.util.List<String> x`), which is not a value.
func (f *tokFacts) declType(i int) bool {
	j := i
	for f.ident(j) && f.is(j+1, ".") {
		j += 2
	}
	return f.is(j+1, "<") || f.is(j+1, "[") && f.is(j+2, "]") || f.ident(j+1) && !f.python && !noCall[f.toks[j+1].Text]
}

// typePosition reports whether the chain follows a keyword that introduces a
// type name.
func (f *tokFacts) typePosition(i int) bool {
	if !f.ident(i - 1) {
		return false
	}
	switch f.toks[i-1].Text {
	case "throws", "extends", "implements", "instanceof", "new", "class", "interface":
		return true
	}
	return false
}

// assignBefore names the variable assigned just before token at, looking
// through a cast: `key = (byte[]) f()`.
func (f *tokFacts) assignBefore(at int) string {
	j := at - 1
	if f.is(j, ")") {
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
		for k := j + 1; k < at-1; k++ {
			if !(f.toks[k].Kind == TokIdent || f.is(k, ".") || f.is(k, "[") || f.is(k, "]")) {
				return ""
			}
		}
		j--
	}
	if f.is(j, "=") && f.ident(j-1) {
		return f.toks[j-1].Text
	}
	return ""
}

func (f *tokFacts) callLike(i, e int, path string, t Token) {
	prev := i - 1
	if f.python {
		if f.ident(prev) && (f.toks[prev].Text == "def" || f.toks[prev].Text == "class") {
			return
		}
	} else if f.ident(prev) && f.toks[prev].Text != "new" && !noCall[f.toks[prev].Text] || f.is(prev, ">") || f.is(prev, "]") {
		f.synth(i, e) // a declaration: method headers can still be a trust-all manager
		return
	}
	if !strings.Contains(path, ".") && noCall[path] {
		return
	}
	kind, at := FactCall, i
	if f.ident(prev) && f.toks[prev].Text == "new" {
		kind, at = FactNew, prev
	}
	fact := Fact{Kind: kind, Path: path, Args: f.args(e + 1)}
	if strings.Count(path, ".") == 1 && kind == FactCall && !notReceiver[firstOf(path)] {
		fact.Receiver = firstOf(path)
	}
	fact.AssignTo = f.assignBefore(at)
	f.add(f.toks[at], fact)
}

// synth recognises the two Java shapes that disable TLS checks from the
// method header the lexer sees.
func (f *tokFacts) synth(i, e int) {
	name := f.toks[i].Text
	cl := f.match(e + 1)
	if cl < 0 {
		return
	}
	j := cl + 1
	for j < len(f.toks) && !f.is(j, "{") && !f.is(j, ";") {
		j++
	}
	if !f.is(j, "{") {
		return
	}
	switch name {
	case "checkServerTrusted":
		if f.is(j+1, "}") {
			f.add(f.toks[i], Fact{Kind: FactCall, Path: SynthTrustAll})
		}
	case "verify":
		if f.ident(j+1) && f.toks[j+1].Text == "return" && f.ident(j+2) && f.toks[j+2].Text == "true" && f.is(j+3, ";") && f.is(j+4, "}") {
			for k := i - 1; k >= 0 && k > i-40; k-- {
				if f.ident(k) && strings.HasSuffix(f.toks[k].Text, "HostnameVerifier") {
					f.add(f.toks[i], Fact{Kind: FactCall, Path: SynthHostnameAll})
					break
				}
			}
		}
	}
}

// lambdaVerifier finds `(host, session) -> true` handed to a hostname-verifier
// setter or stored in a HostnameVerifier.
func (f *tokFacts) lambdaVerifier(i int) {
	if !(f.ident(i+1) && f.toks[i+1].Text == "true" && (f.is(i+2, ")") || f.is(i+2, ";") || f.is(i+2, ","))) {
		return
	}
	start := i - 1
	if f.is(start, ")") {
		d := 0
		for ; start >= 0; start-- {
			if f.is(start, ")") {
				d++
			} else if f.is(start, "(") {
				if d--; d == 0 {
					break
				}
			}
		}
	}
	if start < 0 {
		return
	}
	for k := start - 1; k >= 0 && k > start-16 && !f.is(k, ";") && !f.is(k, "{") && !f.is(k, "}"); k-- {
		if f.ident(k) && strings.Contains(strings.ToLower(f.toks[k].Text), "hostnameverifier") {
			f.add(f.toks[start], Fact{Kind: FactCall, Path: SynthHostnameAll})
			return
		}
	}
}
