// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"strconv"
	"strings"
	"sync"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

// cpat is one rule pattern with its qualified name split for matching.
type cpat struct {
	rule *rules.Rule
	p    *rules.Pattern
	kind string
	// name is the qualified path of a call, const or new pattern.
	name string
	// typ and method split a method pattern; kwarg uses call (a dotted path or
	// type#method) and kw.
	typ, method string
	call, kw    string
	// pkg, owner and field split a field pattern.
	pkg, owner, field string
}

type patKey struct {
	rs   *rules.Set
	lang string
}

var patCache sync.Map // patKey -> []cpat

func patternsFor(rs *rules.Set, lang string) []cpat {
	k := patKey{rs, lang}
	if v, ok := patCache.Load(k); ok {
		return v.([]cpat)
	}
	var out []cpat
	for i := range rs.Rules {
		r := &rs.Rules[i]
		if !r.AppliesTo(lang) {
			continue
		}
		for j := range r.Patterns {
			p := &r.Patterns[j]
			c := cpat{rule: r, p: p, kind: p.Kind()}
			switch c.kind {
			case "import":
				c.name = p.Import
			case "call":
				c.name = p.Call
			case "const":
				c.name = p.Const
			case "new":
				c.name = p.New
			case "method":
				c.typ, c.method = p.MethodParts()
			case "kwarg":
				c.call, c.kw = p.KwargParts()
				if t, m, ok := strings.Cut(c.call, "#"); ok {
					c.typ, c.method = t, m
				}
			case "field":
				rest, field := splitLast(p.Field)
				c.pkg, c.owner = splitLast(rest)
				c.field = field
			case "object_key":
				c.field = p.ObjectKey
			default:
				continue // literal tables are W42-07's
			}
			out = append(out, c)
		}
	}
	v, _ := patCache.LoadOrStore(k, out)
	return v.([]cpat)
}

func splitLast(s string) (string, string) {
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		return s[:i], s[i+1:]
	}
	return "", s
}

// nameMatches compares a qualified name with a pattern, which may end in *.
func nameMatches(pattern, name string) bool {
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(name, p)
	}
	return pattern == name
}

// scope is the file's import table.
type scope struct {
	js    bool
	binds map[string]string
	wild  []string
	mods  []string
}

func newScope(lang string, facts []Fact) *scope {
	s := &scope{binds: map[string]string{}, js: lang == "javascript" || lang == "typescript"}
	if lang == "java" {
		s.wild = append(s.wild, "java.lang")
	}
	for i := range facts {
		f := &facts[i]
		if f.Kind != FactImport {
			continue
		}
		if pkg, ok := strings.CutSuffix(f.Path, ".*"); ok {
			s.wild = append(s.wild, pkg)
			s.mods = append(s.mods, pkg)
			continue
		}
		s.mods = append(s.mods, f.Path)
		if f.Alias != "" {
			s.binds[f.Alias] = f.Path
		}
	}
	return s
}

// candidates are the qualified names a chain may stand for. A bound head
// resolves to its import; otherwise the chain as written (a fully qualified
// name) and each wildcard package are tried.
func (s *scope) candidates(path string) []string {
	if s.js {
		path = jsGlobalPath(path)
	}
	head, rest := firstSeg(path)
	if q, ok := s.binds[head]; ok {
		return []string{q + rest}
	}
	if g, ok := jsGlobals[head]; ok && s.js {
		return []string{g + rest, path}
	}
	out := make([]string, 0, 1+len(s.wild))
	out = append(out, path)
	for _, w := range s.wild {
		out = append(out, w+"."+path)
	}
	return out
}

// jsGlobals name what an unimported JavaScript global stands for: the WebCrypto
// object, and the browser builds of crypto-js and node-forge.
var jsGlobals = map[string]string{"crypto": "webcrypto", "CryptoJS": "crypto-js", "forge": "node-forge"}

// jsGlobalPath drops the window, self or globalThis a global is reached through.
func jsGlobalPath(p string) string {
	for _, pre := range []string{"globalThis.", "window.", "self."} {
		if r, ok := strings.CutPrefix(p, pre); ok {
			return r
		}
	}
	return p
}

// imports reports whether the file imports pkg, a parent of it or a child.
func (s *scope) imports(pkg string) bool {
	for _, m := range s.mods {
		if m == pkg || strings.HasPrefix(m, pkg+".") || strings.HasPrefix(pkg, m+".") {
			return true
		}
	}
	return false
}

// varInfo is what an assignment tells about a local variable.
type varInfo struct {
	typs []string
	alg  Arg
}

type matcher struct {
	lang    string
	pats    []cpat
	sc      *scope
	src     []byte
	lexer   bool
	vars    map[string]varInfo // function + "\x00" + name
	hits    []codescan.Hit
	seen    map[[2]int]bool
	usedFor map[int]bool
	// fills maps a buffer name to the functions where a random source wrote
	// into it earlier in the file.
	fills map[string][]string
	facts []Fact
}

// tableCodes are the rules about naming an algorithm. A dictionary literal
// that maps OIDs or names to such a constant (a lookup table) names the
// algorithm without using it; a table of configuration values stays a use.
var tableCodes = map[string]bool{"code.broken_hash": true, "code.broken_cipher": true, "code.insecure_mode": true}

// parameterCodes are the rules about a value handed to an API: a constant IV,
// a literal key, a small key size or iteration count. Inside an expected-
// exception block that value is being rejected. The rules that name an
// algorithm (broken_cipher, broken_hash, insecure_mode) are left alone: a test
// that builds DES under assertRaises still names and instantiates DES.
var parameterCodes = map[string]bool{
	"code.static_iv": true, "code.hardcoded_key": true, "code.key_below_policy": true, "code.weak_kdf": true,
}

// inert reports whether f is an argument of the pattern's inert_in call whose
// other arguments are integer literals: dummy contents, no key.
func (m *matcher) inert(f *Fact, p *rules.Pattern) bool {
	if p.InertIn == "" || f.Outer == 0 || f.Outer > len(m.facts) {
		return false
	}
	o := &m.facts[f.Outer-1]
	hit := false
	for _, q := range m.sc.candidates(o.Path) {
		hit = hit || nameMatches(p.InertIn, q)
	}
	ints := 0
	for _, a := range o.Args {
		switch a.Kind {
		case KindInt:
			ints++
		case KindOther:
		default:
			return false
		}
	}
	return hit && ints >= 2
}

// fillMethods write random bytes into the buffer passed to them. A constant
// array that is filled before use is not a constant IV, nonce or key.
var fillMethods = map[string]bool{
	"nextBytes": true, "NextBytes": true, "GetBytes": true, "GetNonZeroBytes": true, "Fill": true,
	"getRandomValues": true, "randomFillSync": true, "randomFill": true,
}

func (m *matcher) noteFill(f *Fact) {
	if f.Kind != FactCall || !fillMethods[lastSeg(f.Path)] {
		return
	}
	for _, a := range f.Args {
		name := a.Ref
		if name == "" && a.Kind == KindIdent {
			name = lastSeg(a.Text)
		}
		if name != "" {
			m.fills[name] = append(m.fills[name], f.Function)
		}
	}
}

// filled reports whether buffer name was filled from a random source earlier
// in the function of f, or in a function around it or inside it (a field or a
// lambda).
func (m *matcher) filled(f *Fact, name string) bool {
	for _, fn := range m.fills[name] {
		if fn == f.Function || strings.HasPrefix(fn, f.Function+".") || strings.HasPrefix(f.Function, fn+".") {
			return true
		}
	}
	return false
}

// Apply judges facts against the rules that cover lang. fromLexer marks the
// hits of a lexer-path file: it lowers their confidence from high to medium.
func Apply(lang string, rs *rules.Set, facts []Fact, src []byte, fromLexer bool) []codescan.Hit {
	m := &matcher{lang: lang, pats: patternsFor(rs, lang), sc: newScope(lang, facts), src: src, lexer: fromLexer,
		vars: map[string]varInfo{}, seen: map[[2]int]bool{}, usedFor: map[int]bool{}, fills: map[string][]string{}, facts: facts}
	for i := range facts {
		m.fact(i, &facts[i])
	}
	return m.hits
}

func (m *matcher) fact(idx int, f *Fact) {
	switch f.Kind {
	case FactImport:
		for _, c := range m.pats {
			if c.kind == "import" && c.name == f.Path {
				m.try(idx, f, c, "", nil)
			}
		}
	case FactCall, FactNew:
		m.callish(idx, f)
	case FactConst:
		for _, q := range m.sc.candidates(f.Path) {
			for _, c := range m.pats {
				if c.kind == "const" && nameMatches(c.name, q) {
					m.try(idx, f, c, q, nil)
				}
			}
		}
	case FactField:
		m.field(idx, f)
	}
}

func (m *matcher) callish(idx int, f *Fact) {
	m.noteFill(f)
	cands := m.sc.candidates(f.Path)
	var info *varInfo
	if f.Kind == FactCall && f.Receiver != "" {
		info = m.lookup(f)
	}
	for _, c := range m.pats {
		switch c.kind {
		case "call":
			if f.Kind != FactCall {
				continue
			}
			for _, q := range cands {
				if nameMatches(c.name, q) {
					m.try(idx, f, c, q, nil)
					break
				}
			}
		case "new":
			if f.Kind != FactNew {
				continue
			}
			for _, q := range cands {
				if nameMatches(c.name, q) {
					m.try(idx, f, c, q, nil)
					break
				}
			}
		case "method":
			if info != nil && m.typeIs(info, c.typ) && nameMatches(c.method, lastSeg(f.Path)) {
				m.try(idx, f, c, c.typ, info)
			}
		case "kwarg":
			if m.kwargTarget(c, f, cands, info) {
				m.try(idx, f, c, "", info)
			}
		}
	}
	if f.AssignTo != "" {
		m.record(f, cands)
	}
}

func (m *matcher) kwargTarget(c cpat, f *Fact, cands []string, info *varInfo) bool {
	if c.typ != "" {
		return info != nil && m.typeIs(info, c.typ) && nameMatches(c.method, lastSeg(f.Path))
	}
	for _, q := range cands {
		if nameMatches(c.call, q) {
			return true
		}
	}
	return false
}

func (m *matcher) typeIs(info *varInfo, typ string) bool {
	for _, t := range info.typs {
		if t == typ {
			return true
		}
	}
	return false
}

func (m *matcher) key(f *Fact, name string) string { return f.Function + "\x00" + name }

// record notes the type of the variable a call or constructor result is
// assigned to, so a later method call on it matches <type>#<method>. A factory
// call (Java Type.getInstance) yields its class; a Python call is the class.
func (m *matcher) record(f *Fact, cands []string) {
	var typs []string
	for _, q := range cands {
		if f.Kind == FactCall && (m.lang == "java" || m.lang == "csharp") {
			q, _ = splitLast(q)
		}
		typs = append(typs, q)
	}
	info := varInfo{typs: typs}
	for _, a := range f.Args {
		if a.Kind == KindString {
			info.alg = a
			break
		}
	}
	m.vars[m.key(f, f.AssignTo)] = info
	if f.Function == "" || (m.lang == "java" || m.lang == "csharp") && !strings.Contains(f.Function, ".") {
		// File scope, or a field initialiser: visible to every function.
		m.vars[m.key(&Fact{}, f.AssignTo)] = info
	}
}

func (m *matcher) lookup(f *Fact) *varInfo {
	if v, ok := m.vars[m.key(f, f.Receiver)]; ok {
		return &v
	}
	if v, ok := m.vars[m.key(&Fact{}, f.Receiver)]; ok {
		return &v
	}
	return nil
}

func (m *matcher) field(idx int, f *Fact) {
	name := lastSeg(f.Path)
	for _, c := range m.pats {
		switch {
		case c.kind == "object_key" && f.Path == "{}."+c.field:
			if m.valueOK(c.p, f.Value) {
				m.try(idx, f, c, "", nil)
			}
		case c.kind == "field" && !strings.HasPrefix(f.Path, "{}.") && c.field == name && m.sc.imports(c.pkg):
			// No type information: any receiver counts once the file imports
			// the pattern's package, as in the Go detector.
			if m.valueOK(c.p, f.Value) {
				m.try(idx, f, c, c.pkg+"."+c.owner, nil)
			}
		}
	}
}

// valueOK applies equals and in to a field value. A value it cannot read
// never matches.
func (m *matcher) valueOK(p *rules.Pattern, v *Arg) bool {
	if p.Equals == "" && len(p.In) == 0 {
		return true
	}
	if v == nil || v.Kind == KindOther || v.Kind == KindLambda {
		return false
	}
	if p.Equals != "" {
		return v.Text == p.Equals
	}
	for _, in := range p.In {
		if v.Kind == KindIdent {
			for _, q := range m.sc.candidates(v.Text) {
				if q == in {
					return true
				}
			}
			continue
		}
		if n, err := strconv.ParseInt(in, 0, 64); err == nil {
			if got, err := strconv.ParseInt(v.Text, 0, 64); err == nil && got == n {
				return true
			}
		} else if v.Kind == KindString && v.Text == in {
			return true
		}
	}
	return false
}

func intOf(a Arg) (int64, bool) {
	if a.Kind != KindInt {
		return 0, false
	}
	n, err := strconv.ParseInt(a.Text, 0, 64)
	return n, err == nil
}

// assignNames are the identifiers whose name decides assign_to: where the
// result goes, and the buffer a fill method writes into.
func assignNames(f *Fact) []string {
	names := []string{f.AssignTo}
	if m := lastSeg(f.Path); m == "nextBytes" || m == "NextBytes" || m == "Read" {
		if p := f.positional(); len(p) > 0 && p[0].Kind == KindIdent {
			names = append(names, lastSeg(p[0].Text))
		}
	}
	return names
}

// try tests the argument conditions of one pattern against a fact and, if
// they hold, records the hit. q is the qualified name that matched.
func (m *matcher) try(idx int, f *Fact, c cpat, q string, info *varInfo) {
	p := c.p
	if k := [2]int{idx, ruleNum(c.rule)}; m.seen[k] {
		return
	}
	if f.Ctx&CtxTable != 0 && tableCodes[c.rule.Code] || m.inert(f, p) {
		return
	}
	if p.Except != "" {
		n, v := p.ExceptParts()
		for _, a := range f.Args {
			if a.Name == n && a.Text == v {
				return
			}
		}
	}
	if c.kind == "kwarg" {
		ok := false
		for _, a := range f.Args {
			if a.Name == c.kw && (p.Equals == "" || a.Text == p.Equals) {
				ok = true
			}
		}
		if !ok {
			return
		}
	}
	if p.LiteralArg != nil {
		if a, ok := f.argAt(*p.LiteralArg, p.ArgName); !ok || !a.IsConst() || a.Ref != "" && m.filled(f, a.Ref) {
			return
		}
	}
	if p.IntArg != nil {
		a, ok := f.argAt(*p.IntArg, p.ArgName)
		if n, isInt := intOf(a); !ok || !isInt || n >= int64(p.Below) {
			return
		}
	}
	if p.IntArg != nil && p.Algorithm == "PBKDF2" && strings.Contains(strings.ToLower(f.Function), "scrypt") {
		if a, _ := f.argAt(*p.IntArg, p.ArgName); a.Kind == KindInt && a.Text == "1" {
			return // scrypt's own PBKDF2 steps (RFC 7914 fixes c = 1), not a password hash
		}
	}
	if p.AssignTo != "" {
		matched := false
		for _, n := range assignNames(f) {
			if n != "" && p.AssignMatches(n) {
				matched = true
			}
		}
		if !matched {
			return
		}
	}
	alg, mode, bits, ok := m.algorithm(c, f, info)
	if !ok {
		return
	}
	if p.BitsArg != nil {
		if a, found := f.argAt(*p.BitsArg, p.ArgName); found {
			if n, isInt := intOf(a); isInt && n > 0 && n < 1<<31 {
				bits = int(n)
			}
		}
	}
	m.seen[[2]int{idx, ruleNum(c.rule)}] = true
	m.emit(idx, f, c, q, alg, mode, bits)
}

// algorithm resolves the algorithm, mode and key size a pattern reports. ok is
// false when a transform filter rejects the argument.
func (m *matcher) algorithm(c cpat, f *Fact, info *varInfo) (alg, mode string, bits int, ok bool) {
	p := c.p
	alg, mode = p.Algorithm, p.Mode
	switch {
	case p.AlgorithmArg != nil && p.Transform != "":
		a, found := f.argAt(*p.AlgorithmArg, p.ArgName)
		if !found {
			return "", "", 0, false
		}
		got, good := parseTransform(p.Transform, a)
		if !good {
			return "", "", 0, false
		}
		if p.Algorithm != "" && !strings.EqualFold(got.Algorithm, p.Algorithm) {
			return "", "", 0, false
		}
		if p.Mode != "" {
			// A bare JCA name means the provider's default mode, which counts
			// when a rule filters on one.
			eff := got.Mode
			if eff == "" {
				eff = got.DefaultMode
			}
			if !strings.EqualFold(eff, p.Mode) {
				return "", "", 0, false
			}
		}
		if alg == "" {
			alg = got.Algorithm
		}
		if mode == "" {
			mode = got.Mode
		}
		bits = got.Bits
	case p.AlgorithmArg != nil:
		alg = "unknown"
		if a, found := f.argAt(*p.AlgorithmArg, p.ArgName); found && a.Kind == KindString {
			alg = a.Text
		}
	case alg == "" && info != nil && info.alg.Kind == KindString:
		// An instance method inherits the algorithm its factory call named.
		if got, good := parseTransform(m.defaultTransform(), info.alg); good {
			alg, bits = got.Algorithm, got.Bits
			if mode == "" {
				mode = got.Mode
			}
		}
	}
	return alg, mode, bits, true
}

func (m *matcher) defaultTransform() string {
	switch m.lang {
	case "java":
		return "jca"
	case "csharp":
		return "dotnet"
	}
	return "openssl"
}

func (m *matcher) emit(idx int, f *Fact, c cpat, q, alg, mode string, bits int) {
	h := codescan.Hit{
		RuleID: c.rule.ID, Line: f.Line, Column: f.Col, Function: f.Function,
		Statement: m.stmt(f), Algorithm: alg, Mode: mode, Curve: c.p.Curve, KeyBits: bits,
	}
	if m.lexer && c.rule.Confidence == "high" {
		h.Confidence = "medium"
	}
	if f.Ctx&CtxExpectError != 0 && parameterCodes[c.rule.Code] {
		// A negative test hands the weak parameter to code that must reject
		// it. It is not dropped, because the same shape in a real path is a
		// finding, but it is far less likely to be one.
		h.Confidence = "low"
		h.Severity = lowerSeverity(c.rule.Severity)
	}
	if !m.usedFor[idx] && q != "" {
		m.usedFor[idx] = true
		ua := alg
		if ua == "" {
			ua = "unknown"
		}
		lib, _ := splitLast(q)
		if c.kind == "method" {
			lib = q
		}
		h.Usage = &codescan.Usage{Kind: "api_call", Line: f.Line, Language: m.lang, Algorithm: ua, Mode: mode,
			Curve: c.p.Curve, KeyBits: bits, Library: lib}
	}
	m.hits = append(m.hits, h)
}

// lowerSeverity is one level under s and never under low; a rule already at
// low or info keeps its severity.
func lowerSeverity(s string) string {
	if r := rules.SeverityRank(s); r > 1 {
		return rules.Severities[r-1]
	}
	return s
}

func (m *matcher) stmt(f *Fact) string {
	if f.Stmt[1] <= f.Stmt[0] || int(f.Stmt[1]) > len(m.src) {
		return ""
	}
	return string(m.src[f.Stmt[0]:f.Stmt[1]])
}

// ruleNum is a small stable number for a rule, for de-duplication.
func ruleNum(r *rules.Rule) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(r.ID, "KK"))
	return n
}
