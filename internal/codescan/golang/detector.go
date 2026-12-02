// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package golang is the Go detector: it reads a file with go/parser, resolves
// import aliases and same-file constants, and reports what the rules name. It
// never runs the go tool (D-344), so it needs no module cache and no network.
package golang

import (
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

// Rules whose meaning needs more than a pattern can say. The pattern still
// names the call and the algorithm; the extra condition lives here.
const (
	ruleHMACHash = "KK0103" // hmac.New is a hit only when its hash is MD5 or SHA-1
	ruleECB      = "KK0105" // a block Encrypt or Decrypt inside a loop
	ruleCBCNoMAC = "KK0106" // CBC with no crypto/hmac in the same function
	ruleStaticIV = "KK0107" // also covers the nonce argument of an AEAD Seal
)

const (
	pathHMAC   = "crypto/hmac"
	pathCipher = "crypto/cipher"
)

// blockCtors name the cipher a block value came from.
var blockCtors = map[string]string{
	"crypto/aes.NewCipher":                     "AES",
	"crypto/des.NewCipher":                     "DES",
	"crypto/des.NewTripleDESCipher":            "3DES",
	"golang.org/x/crypto/blowfish.NewCipher":   "Blowfish",
	"golang.org/x/crypto/chacha20poly1305.New": "ChaCha20-Poly1305",
}

// hashCtors name the hash a constructor builds.
var hashCtors = map[string]string{"crypto/md5.New": "MD5", "crypto/sha1.New": "SHA-1"}

type detector struct{}

// New returns the Go detector.
func New() codescan.Detector { return detector{} }

func (detector) Name() string { return "go" }

func (detector) Accepts(f *codescan.File) bool { return f.Language == "go" }

// cpat is one pattern with its qualified name split.
type cpat struct {
	rule *rules.Rule
	p    *rules.Pattern
	path string
	typ  string // field patterns only
	name string // function, constant or field name
}

func splitLast(s string) (string, string) {
	i := strings.LastIndex(s, ".")
	if i < 0 {
		return s, ""
	}
	return s[:i], s[i+1:]
}

func buildPatterns(rs *rules.Set) []cpat {
	var out []cpat
	for i := range rs.Rules {
		r := &rs.Rules[i]
		if !r.AppliesTo("go") {
			continue
		}
		for j := range r.Patterns {
			p := &r.Patterns[j]
			c := cpat{rule: r, p: p}
			switch p.Kind() {
			case "import":
				c.path = p.Import
			case "call":
				c.path, c.name = splitLast(p.Call)
			case "const":
				c.path, c.name = splitLast(p.Const)
			case "field":
				rest, field := splitLast(p.Field)
				c.path, c.typ = splitLast(rest)
				c.name = field
			default:
				continue
			}
			out = append(out, c)
		}
	}
	return out
}

func nameMatches(pattern, name string) bool {
	if p, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(name, p)
	}
	return pattern == name
}

// funcState is what one top-level function declaration contributes.
type funcState struct {
	blocks   map[string]string // variable -> cipher it was built from
	ecb      map[string]cpat   // variable -> ECB pattern its constructor matched
	usesHMAC bool
	body     *ast.BlockStmt
}

type walker struct {
	fset  *token.FileSet
	src   []byte
	fi    *fileInfo
	pats  []cpat
	rs    *rules.Set
	fn    string
	st    funcState
	stack []ast.Node
	hits  []codescan.Hit
	seen  map[token.Pos]bool
	// scrypt is set for a file that implements scrypt (its package or file
	// name says so): RFC 7914 defines its two PBKDF2 steps with c = 1.
	scrypt bool
}

func (detector) Detect(ctx context.Context, f *codescan.File, rs *rules.Set) (hits []codescan.Hit, err error) {
	// A parser or walker bug must not take the scan down with it.
	defer func() {
		if r := recover(); r != nil {
			hits, err = nil, fmt.Errorf("go detector: %v", r)
		}
	}()
	fset := token.NewFileSet()
	file, perr := parser.ParseFile(fset, f.Path, f.Content, parser.ParseComments|parser.SkipObjectResolution)
	if file == nil {
		return nil, perr
	}
	w := &walker{fset: fset, src: f.Content, fi: newFileInfo(file), pats: buildPatterns(rs), rs: rs, seen: map[token.Pos]bool{},
		scrypt: isScrypt(file.Name.Name) || isScrypt(f.Path)}
	for _, d := range file.Decls {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		w.enter(d)
		ast.Walk(w, d)
	}
	return w.hits, nil
}

// enter sets the per-function state before a top-level declaration is walked.
func (w *walker) enter(d ast.Decl) {
	w.fn, w.st = "", funcState{}
	w.fi.sc.local = nil
	fd, ok := d.(*ast.FuncDecl)
	if !ok {
		return
	}
	w.fn = funcName(fd)
	if fd.Body == nil {
		return
	}
	w.fi.sc.local = map[string]constDef{}
	collectConsts(w.fi.sc.local, fd.Body, false)
	w.st = funcState{blocks: map[string]string{}, ecb: map[string]cpat{}, body: fd.Body}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			w.noteBlocks(x)
		case *ast.SelectorExpr:
			if id, ok := x.X.(*ast.Ident); ok && w.fi.imports[id.Name] == pathHMAC {
				w.st.usesHMAC = true
			}
		}
		return true
	})
}

// noteBlocks records `b, err := aes.NewCipher(k)` so a later mode call or
// Encrypt on b knows its cipher.
func (w *walker) noteBlocks(a *ast.AssignStmt) {
	for i, rhs := range a.Rhs {
		call, ok := rhs.(*ast.CallExpr)
		if !ok {
			continue
		}
		li := 0
		if len(a.Lhs) == len(a.Rhs) {
			li = i
		}
		if li >= len(a.Lhs) {
			continue
		}
		id, ok := a.Lhs[li].(*ast.Ident)
		if !ok || id.Name == "_" {
			continue
		}
		for _, q := range w.fi.qualify(call.Fun) {
			if alg, ok := blockCtors[q.path+"."+q.name]; ok {
				w.st.blocks[id.Name] = alg
			}
			for _, cp := range w.pats {
				if cp.rule.ID == ruleECB && cp.p.Kind() == "call" && cp.path == q.path && nameMatches(cp.name, q.name) {
					w.st.ecb[id.Name] = cp
				}
			}
		}
	}
}

func isScrypt(s string) bool { return strings.Contains(strings.ToLower(s), "scrypt") }

func funcName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	t, ptr := fd.Recv.List[0].Type, false
	for {
		switch x := t.(type) {
		case *ast.StarExpr:
			t, ptr = x.X, true
			continue
		case *ast.ParenExpr:
			t = x.X
			continue
		case *ast.IndexExpr:
			t = x.X
			continue
		case *ast.IndexListExpr:
			t = x.X
			continue
		case *ast.Ident:
			if ptr {
				return "(*" + x.Name + ")." + fd.Name.Name
			}
			return "(" + x.Name + ")." + fd.Name.Name
		}
		return fd.Name.Name
	}
}

func (w *walker) Visit(n ast.Node) ast.Visitor {
	if n == nil {
		w.stack = w.stack[:len(w.stack)-1]
		return nil
	}
	w.stack = append(w.stack, n)
	switch x := n.(type) {
	case *ast.ImportSpec:
		w.importSpec(x)
	case *ast.CallExpr:
		w.call(x)
	case *ast.CompositeLit:
		w.composite(x)
	case *ast.AssignStmt:
		w.assign(x)
	case *ast.SelectorExpr:
		w.constUse(x)
	}
	return w
}

func (w *walker) importSpec(s *ast.ImportSpec) {
	p, err := strconv.Unquote(s.Path.Value)
	if err != nil {
		return
	}
	for _, cp := range w.pats {
		if cp.p.Kind() == "import" && cp.path == p {
			w.emit(s, cp, cp.p.Algorithm, 0, nil)
		}
	}
}

func (w *walker) arg(c *ast.CallExpr, i int) ast.Expr {
	if i < 0 || i >= len(c.Args) {
		return nil
	}
	return c.Args[i]
}

func (w *walker) constArg(c *ast.CallExpr, i int) bool {
	a := w.arg(c, i)
	if a == nil {
		return false
	}
	_, ok := w.fi.eval(a, 0)
	return ok
}

func (w *walker) call(c *ast.CallExpr) {
	if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
		w.methodCall(c, sel)
	}
	for _, q := range w.fi.qualify(c.Fun) {
		for _, cp := range w.pats {
			if cp.p.Kind() == "call" && cp.rule.ID != ruleECB && cp.path == q.path && nameMatches(cp.name, q.name) {
				w.callHit(c, cp)
			}
		}
	}
}

func (w *walker) callHit(c *ast.CallExpr, cp cpat) {
	p := cp.p
	if p.LiteralArg != nil && !w.constArg(c, *p.LiteralArg) {
		return
	}
	if p.IntArg != nil {
		v, ok := w.evalArg(c, *p.IntArg)
		if !ok || v.k != kInt || v.i >= int64(p.Below) {
			return
		}
	}
	if p.AssignTo != "" && !w.assignedTo(c, cp) {
		return
	}
	if p.IntArg != nil && p.Algorithm == "PBKDF2" && (w.scrypt || isScrypt(w.fn)) {
		if v, ok := w.evalArg(c, *p.IntArg); ok && v.k == kInt && v.i == 1 {
			return // scrypt's own PBKDF2 steps, not a password hash work factor
		}
	}
	alg := p.Algorithm
	switch {
	case cp.rule.ID == ruleHMACHash && cp.path == pathHMAC:
		if alg = w.hashOf(w.arg(c, 0)); alg == "" {
			return
		}
	case cp.rule.ID == ruleCBCNoMAC && w.st.usesHMAC:
		return
	case alg == "" && cp.path == pathCipher:
		alg = w.blockAlg(w.arg(c, 0))
	}
	if p.AlgorithmArg != nil {
		alg = "unknown"
		if v, ok := w.evalArg(c, *p.AlgorithmArg); ok && v.k == kString {
			alg = v.s
		}
	}
	bits := 0
	if p.BitsArg != nil {
		if v, ok := w.evalArg(c, *p.BitsArg); ok && v.k == kInt && v.i > 0 && v.i < 1<<31 {
			bits = int(v.i)
		}
	}
	w.emit(c, cp, alg, bits, c)
}

func (w *walker) evalArg(c *ast.CallExpr, i int) (value, bool) {
	a := w.arg(c, i)
	if a == nil {
		return value{}, false
	}
	return w.fi.eval(a, 0)
}

// hashOf names the hash when e is md5.New or sha1.New.
func (w *walker) hashOf(e ast.Expr) string {
	if e == nil {
		return ""
	}
	for _, q := range w.fi.qualify(e) {
		if alg, ok := hashCtors[q.path+"."+q.name]; ok {
			return alg
		}
	}
	return ""
}

func (w *walker) blockAlg(e ast.Expr) string {
	if id, ok := e.(*ast.Ident); ok {
		if alg, ok := w.st.blocks[id.Name]; ok {
			return alg
		}
	}
	return "unknown"
}

// methodCall handles the two checks on method calls: ECB and the AEAD nonce.
func (w *walker) methodCall(c *ast.CallExpr, sel *ast.SelectorExpr) {
	switch sel.Sel.Name {
	case "Encrypt", "Decrypt":
		id, ok := sel.X.(*ast.Ident)
		if !ok || !w.inLoop() {
			return
		}
		if cp, ok := w.st.ecb[id.Name]; ok && !w.countsUp(c) {
			w.emit(c, cp, cp.p.Algorithm, 0, c)
		}
	case "Seal":
		r, ok := w.rs.ByID(ruleStaticIV)
		if !ok || len(c.Args) != 4 || !w.constArg(c, 1) || !w.importsAEAD() {
			return
		}
		w.emit(c, cpat{rule: r, p: &rules.Pattern{}, path: pathCipher}, "", 0, c)
	}
}

// chainOf names a variable or field path, looking through index, slice, star
// and paren: g.v[:] and g.v[j] are both "g.v".
func chainOf(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		if base := chainOf(x.X); base != "" {
			return base + "." + x.Sel.Name
		}
	case *ast.IndexExpr:
		return chainOf(x.X)
	case *ast.SliceExpr:
		return chainOf(x.X)
	case *ast.StarExpr:
		return chainOf(x.X)
	case *ast.ParenExpr:
		return chainOf(x.X)
	case *ast.UnaryExpr:
		return chainOf(x.X)
	}
	return ""
}

// incrementers name the methods and functions that step a counter.
var incrementers = []string{"inc", "incr", "increment", "bump", "next"}

// countsUp reports whether the block a call encrypts is a counter that the
// same function increments (NIST CTR_DRBG encrypts V+1, V+2, ...): the source
// is the target of ++ or +=, or the receiver or an argument of an inc*/next*
// call. That is counter mode, not ECB: each block is different by design.
func (w *walker) countsUp(c *ast.CallExpr) bool {
	if len(c.Args) < 2 || w.st.body == nil {
		return false
	}
	ctr := chainOf(c.Args[1])
	if ctr == "" {
		return false
	}
	owner, _, _ := strings.Cut(ctr, ".")
	found := false
	ast.Inspect(w.st.body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.IncDecStmt:
			found = found || x.Tok == token.INC && chainOf(x.X) == ctr
		case *ast.AssignStmt:
			if x.Tok == token.ADD_ASSIGN {
				for _, l := range x.Lhs {
					found = found || chainOf(l) == ctr
				}
			}
		case *ast.CallExpr:
			found = found || w.stepsCounter(x, ctr, owner)
		}
		return !found
	})
	return found
}

func (w *walker) stepsCounter(x *ast.CallExpr, ctr, owner string) bool {
	var name, recv string
	switch f := x.Fun.(type) {
	case *ast.SelectorExpr:
		name, recv = f.Sel.Name, chainOf(f.X)
	case *ast.Ident:
		name = f.Name
	}
	lower := strings.ToLower(name)
	step := false
	for _, p := range incrementers {
		step = step || strings.HasPrefix(lower, p)
	}
	if !step {
		return false
	}
	if recv == ctr || recv == owner && owner != ctr {
		return true
	}
	for _, a := range x.Args {
		if chainOf(a) == ctr {
			return true
		}
	}
	return false
}

func (w *walker) importsAEAD() bool {
	return w.fi.paths[pathCipher] || w.fi.paths["golang.org/x/crypto/chacha20poly1305"]
}

func (w *walker) inLoop() bool {
	for _, n := range w.stack {
		switch n.(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			return true
		}
	}
	return false
}

// assignedTo reports whether the call's result, or the slice it fills, goes
// to a name the pattern's assign_to accepts.
func (w *walker) assignedTo(c *ast.CallExpr, cp cpat) bool {
	var names []string
	if cp.name == "Read" || strings.HasSuffix(cp.p.Call, ".Read") {
		if a := w.arg(c, 0); a != nil {
			names = append(names, nameOf(a))
		}
	}
	for i := len(w.stack) - 2; i >= 0; i-- {
		n := w.stack[i]
		switch x := n.(type) {
		case *ast.KeyValueExpr:
			if within(x.Value, c) {
				names = append(names, nameOf(x.Key))
			}
		case *ast.AssignStmt:
			for _, l := range x.Lhs {
				names = append(names, nameOf(l))
			}
		case *ast.ValueSpec:
			for _, id := range x.Names {
				names = append(names, id.Name)
			}
		case *ast.FuncLit:
			i = -1
		}
		if _, isStmt := n.(ast.Stmt); isStmt {
			break
		}
	}
	for _, n := range names {
		if n != "" && cp.p.AssignMatches(n) {
			return true
		}
	}
	return false
}

func within(outer, inner ast.Node) bool {
	return outer.Pos() <= inner.Pos() && inner.End() <= outer.End()
}

func nameOf(e ast.Expr) string {
	switch x := e.(type) {
	case *ast.Ident:
		return x.Name
	case *ast.SelectorExpr:
		return x.Sel.Name
	case *ast.IndexExpr:
		return nameOf(x.X)
	case *ast.SliceExpr:
		return nameOf(x.X)
	case *ast.StarExpr:
		return nameOf(x.X)
	case *ast.ParenExpr:
		return nameOf(x.X)
	case *ast.UnaryExpr:
		return nameOf(x.X)
	}
	return ""
}

func (w *walker) composite(c *ast.CompositeLit) {
	if c.Type == nil {
		return
	}
	for _, q := range w.fi.qualify(c.Type) {
		for _, cp := range w.pats {
			if cp.p.Kind() != "field" || cp.path != q.path || cp.typ != q.name {
				continue
			}
			for _, el := range c.Elts {
				kv, ok := el.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if k, ok := kv.Key.(*ast.Ident); ok && k.Name == cp.name && w.valueOK(cp.p, kv.Value) {
					w.emit(kv, cp, cp.p.Algorithm, 0, nil)
				}
			}
		}
	}
}

// assign handles x.Field = v. Without type information any receiver counts,
// so the file must import the pattern's package.
func (w *walker) assign(a *ast.AssignStmt) {
	if a.Tok != token.ASSIGN || len(a.Lhs) != len(a.Rhs) {
		return
	}
	for i, l := range a.Lhs {
		sel, ok := l.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		for _, cp := range w.pats {
			if cp.p.Kind() == "field" && w.fi.paths[cp.path] && cp.name == sel.Sel.Name && w.valueOK(cp.p, a.Rhs[i]) {
				w.emit(l, cp, cp.p.Algorithm, 0, nil)
			}
		}
	}
}

// valueOK applies a field pattern's equals and in. A value it cannot resolve
// never matches.
func (w *walker) valueOK(p *rules.Pattern, e ast.Expr) bool {
	if p.Equals == "" && len(p.In) == 0 {
		return true
	}
	v, folded := w.fi.eval(e, 0)
	if p.Equals != "" {
		return folded && v.text() == p.Equals
	}
	q, qualified := w.fi.qualified(e, 0)
	for _, in := range p.In {
		if strings.Contains(in, "/") {
			if qualified && q == in {
				return true
			}
			continue
		}
		if n, err := strconv.ParseInt(in, 0, 64); err == nil {
			if folded && v.k == kInt && v.i == n {
				return true
			}
		} else if folded && v.k == kString && v.s == in {
			return true
		}
	}
	return false
}

func (w *walker) constUse(s *ast.SelectorExpr) {
	id, ok := s.X.(*ast.Ident)
	if !ok {
		return
	}
	path, ok := w.fi.imports[id.Name]
	if !ok || w.inspects() {
		return
	}
	for _, cp := range w.pats {
		if cp.p.Kind() == "const" && cp.path == path && cp.name == s.Sel.Name {
			w.emit(s, cp, cp.p.Algorithm, 0, nil)
		}
	}
}

// inspects reports whether the selector on top of the stack only examines a
// value someone else chose: a switch case, an == or != comparison, or a map
// literal entry (an OID table). Code that grades certificates by their
// signature algorithm names the weak constants without using them, and
// flagging it would bury the real uses.
func (w *walker) inspects() bool {
	if len(w.stack) < 2 {
		return false
	}
	switch p := w.stack[len(w.stack)-2].(type) {
	case *ast.CaseClause:
		return true
	case *ast.BinaryExpr:
		return p.Op == token.EQL || p.Op == token.NEQ
	case *ast.KeyValueExpr:
		if len(w.stack) < 3 {
			return false
		}
		cl, ok := w.stack[len(w.stack)-3].(*ast.CompositeLit)
		if !ok {
			return false
		}
		if _, isMap := cl.Type.(*ast.MapType); isMap {
			return true
		}
		return w.tableRow(len(w.stack) - 3)
	case *ast.CompositeLit:
		return w.tableRow(len(w.stack) - 2)
	}
	return false
}

// tableRow reports whether the composite literal at stack[i] is a row of a
// lookup table: an element of a slice, array or map literal whose elements are
// themselves composite literals (a struct per row), as in x/crypto's OCSP
// signatureAlgorithmDetails. A slice of plain constants is configuration and
// stays a use: CipherSuites: []uint16{...}.
func (w *walker) tableRow(i int) bool {
	row, ok := w.stack[i].(*ast.CompositeLit)
	if !ok || i < 1 {
		return false
	}
	parent := w.stack[i-1]
	if kv, ok := parent.(*ast.KeyValueExpr); ok && i >= 2 && kv.Value == ast.Expr(row) {
		parent = w.stack[i-2]
	}
	table, ok := parent.(*ast.CompositeLit)
	if !ok || table == row {
		return false
	}
	switch table.Type.(type) {
	case *ast.ArrayType, *ast.MapType:
		return true
	}
	return false
}

func (w *walker) emit(n ast.Node, cp cpat, alg string, bits int, call *ast.CallExpr) {
	pos := w.fset.Position(n.Pos())
	h := codescan.Hit{
		RuleID: cp.rule.ID, Line: pos.Line, Column: pos.Column, Function: w.fn,
		Statement: w.statement(), Algorithm: alg, Mode: cp.p.Mode, Curve: cp.p.Curve, KeyBits: bits,
	}
	if call != nil && !w.seen[call.Pos()] {
		w.seen[call.Pos()] = true
		ua := alg
		if ua == "" {
			ua = "unknown"
		}
		h.Usage = &codescan.Usage{
			Kind: "api_call", Line: pos.Line, Language: "go", Algorithm: ua,
			Mode: cp.p.Mode, Curve: cp.p.Curve, KeyBits: bits, Library: cp.path,
		}
	}
	w.hits = append(w.hits, h)
}

// statement is the source of the innermost enclosing statement, or of the
// declaration at file scope. A compound statement contributes its header
// only, so editing its body does not change the fingerprint.
func (w *walker) statement() string {
	for i := len(w.stack) - 1; i >= 0; i-- {
		switch x := w.stack[i].(type) {
		case *ast.BlockStmt:
			continue
		case *ast.IfStmt:
			return w.text(x.Pos(), x.Body.Lbrace)
		case *ast.ForStmt:
			return w.text(x.Pos(), x.Body.Lbrace)
		case *ast.RangeStmt:
			return w.text(x.Pos(), x.Body.Lbrace)
		case *ast.SwitchStmt:
			return w.text(x.Pos(), x.Body.Lbrace)
		case *ast.TypeSwitchStmt:
			return w.text(x.Pos(), x.Body.Lbrace)
		case *ast.SelectStmt:
			return w.text(x.Pos(), x.Body.Lbrace)
		case *ast.CaseClause:
			return w.text(x.Pos(), x.Colon)
		case *ast.CommClause:
			return w.text(x.Pos(), x.Colon)
		case ast.Stmt, *ast.ValueSpec, *ast.ImportSpec, *ast.GenDecl:
			return w.text(x.Pos(), x.End())
		}
	}
	return ""
}

func (w *walker) text(from, to token.Pos) string {
	tf := w.fset.File(from)
	if tf == nil || !from.IsValid() || !to.IsValid() {
		return ""
	}
	a, b := tf.Offset(from), tf.Offset(to)
	if a < 0 || b > len(w.src) || a > b {
		return ""
	}
	return string(w.src[a:b])
}
