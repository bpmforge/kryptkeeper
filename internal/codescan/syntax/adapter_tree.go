// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"regexp"
	"strconv"
	"strings"
)

// maxStmtBytes bounds the text that feeds a fingerprint, so a statement that
// holds a whole anonymous class does not make edits deep inside it change the
// fingerprint of a finding at its head.
const maxStmtBytes = 2000

// ta is the state shared by the tree adapters. Tables are filled in pre-order,
// so a node's ancestors are always known and nothing recurses.
type ta struct {
	t      *Tree
	facts  []Fact
	scope  []int32 // nearest class or function node at or above each node, -1 if none
	stmt   []int32 // nearest statement node at or above each node, -1 if none
	consts map[string][]scopedConst
	// names gives a scope node's name; "" for an unnamed one.
	name func(i int32) string
	// isScope and isStmt classify nodes; compound statements use the span up
	// to their body.
	isScope, isStmt func(typ string) bool
	// context reports the Ctx flags of the fact made at node i.
	context func(i int32) uint8
	factAt  map[int32]int // node -> index of the call or constructor fact made there
}

func newTA(t *Tree) *ta {
	return &ta{t: t, facts: make([]Fact, 0, 64), scope: make([]int32, len(t.Nodes)), stmt: make([]int32, len(t.Nodes)),
		consts: map[string][]scopedConst{}, factAt: map[int32]int{}}
}

// scopedConst is a same-file constant and the byte range where its name means
// it. A local `final byte[] iv` in one method says nothing about another
// method's `iv`.
type scopedConst struct {
	arg      Arg
	from, to uint32
}

var scopeNodes = map[string]bool{"block": true, "class_body": true, "constructor_body": true,
	"interface_body": true, "enum_body": true, "switch_block": true}

// setConst records a constant visible in the block, class body or file that
// holds node scope (a negative scope is the whole file).
func (a *ta) setConst(name string, arg Arg, scope int32) {
	sc := scopedConst{arg: arg, to: ^uint32(0)}
	for s := scope; s >= 0; s = a.t.Nodes[s].Parent {
		if scopeNodes[a.t.Nodes[s].Type] {
			sc.from, sc.to = a.t.Nodes[s].Start, a.t.Nodes[s].End
			break
		}
	}
	a.consts[name] = append(a.consts[name], sc)
}

// classify fills scope and stmt for node i from its parent.
func (a *ta) classify(i int32) {
	n := &a.t.Nodes[i]
	a.scope[i], a.stmt[i] = -1, -1
	if n.Parent >= 0 {
		a.scope[i], a.stmt[i] = a.scope[n.Parent], a.stmt[n.Parent]
	}
	if a.isScope(n.Type) {
		a.scope[i] = i
	}
	if a.isStmt(n.Type) {
		a.stmt[i] = i
	}
}

// function is the dotted chain of enclosing class and function names.
func (a *ta) function(i int32) string {
	var parts []string
	for s := a.scope[i]; s >= 0; s = a.scope[a.t.Nodes[s].Parent] {
		if nm := a.name(s); nm != "" {
			parts = append(parts, nm)
		}
		if a.t.Nodes[s].Parent < 0 {
			break
		}
	}
	for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
		parts[l], parts[r] = parts[r], parts[l]
	}
	return strings.Join(parts, ".")
}

// stmtSpan is the fingerprint span of the statement around node i.
func (a *ta) stmtSpan(i int32) [2]uint32 {
	s := a.stmt[i]
	if s < 0 {
		s = i
	}
	n := &a.t.Nodes[s]
	end := n.End
	for _, f := range []string{"body", "consequence"} {
		if c := a.t.ChildByField(s, f); c >= 0 && a.t.Nodes[c].Start > n.Start {
			end = a.t.Nodes[c].Start
			break
		}
	}
	end = min(end, n.Start+maxStmtBytes)
	return [2]uint32{n.Start, end}
}

func (a *ta) add(i int32, f Fact) {
	n := &a.t.Nodes[i]
	f.Line, f.Col = a.t.Pos(n.Start)
	f.Function = a.function(i)
	f.Stmt = a.stmtSpan(i)
	f.Outer = a.outerCall(i)
	if a.context != nil {
		f.Ctx = a.context(i)
	}
	if f.Kind == FactCall || f.Kind == FactNew {
		a.factAt[i] = len(a.facts)
	}
	a.facts = append(a.facts, f)
}

// outerCall finds the call or constructor fact whose argument list contains
// node i, as 1 + its index in facts.
func (a *ta) outerCall(i int32) int {
	child := i
	for p := a.t.Nodes[i].Parent; p >= 0; child, p = p, a.t.Nodes[p].Parent {
		if idx, ok := a.factAt[p]; ok && a.t.Nodes[child].Field == "arguments" {
			return idx + 1
		}
	}
	return 0
}

// throwsCallee matches the callee of an expected-exception wrapper such as
// assertThrows(() -> ...), Assert.Throws<T>(() => ...) or assert.throws(() => ...).
var throwsCallee = regexp.MustCompile(`^(?i:assertThrows\w*|expectThrows|throws|rejects|assertRaises\w*|throw|throwsasync|throwsexception\w*|shouldthrow\w*)$`)

// calleeText reads the callee of a call node from the given field.
func (a *ta) calleeText(field string) func(p int32) string {
	return func(p int32) string {
		if c := a.t.ChildByField(p, field); c >= 0 {
			return a.t.Text(c)
		}
		return ""
	}
}

// inThrowingArg reports whether node i sits in a lambda or anonymous class
// handed to a call that expects the code to throw. calls are the node types
// that call, lambdas the types that defer code, and callee reads the callee
// text of a call node.
func (a *ta) inThrowingArg(i int32, calls, lambdas map[string]bool, callee func(p int32) string) bool {
	deferred := false
	child := i
	for p := a.t.Nodes[i].Parent; p >= 0; child, p = p, a.t.Nodes[p].Parent {
		typ := a.t.Nodes[p].Type
		if lambdas[typ] {
			deferred = true
		}
		if calls[typ] && deferred && a.t.Nodes[child].Field == "arguments" {
			name := callee(p)
			if k := strings.IndexByte(name, '<'); k >= 0 {
				name = name[:k]
			}
			if throwsCallee.MatchString(lastSeg(strings.TrimSpace(name))) {
				return true
			}
		}
	}
	return false
}

// unescape resolves the simple escapes the lexer also resolves.
func unescape(s string) string {
	if !strings.ContainsRune(s, '\\') {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 >= len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		case 'r':
			b.WriteByte('\r')
		case '0':
			b.WriteByte(0)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

// intArg builds an int argument; text that does not parse stays an int with
// its source text so a comparison simply fails.
func intArg(s string) Arg {
	c := strings.TrimRight(strings.ReplaceAll(s, "_", ""), "lLuUn")
	if n, err := strconv.ParseInt(c, 0, 64); err == nil {
		return Arg{Kind: KindInt, Text: strconv.FormatInt(n, 10)}
	}
	return Arg{Kind: KindOther}
}

// resolve substitutes a same-file constant for a bare identifier argument
// used at node at: the innermost declaration whose scope holds the use.
func (a *ta) resolve(arg Arg, at int32) Arg {
	if arg.Kind != KindIdent {
		return arg
	}
	pos := a.t.Nodes[at].Start
	best, found := scopedConst{}, false
	for _, c := range a.consts[arg.Text] {
		if pos >= c.from && pos < c.to && (!found || c.to-c.from < best.to-best.from) {
			best, found = c, true
		}
	}
	if !found {
		return arg
	}
	c := best.arg
	c.Name = arg.Name
	if c.Kind == KindBytes {
		c.Ref = arg.Text
	}
	return c
}

// chain reads an identifier chain (a.b.c) made of the given leaf types and of
// attribute nodes whose parts are object and member. ok is false when the
// chain has any other node in it (a call result, a subscript).
func (a *ta) chain(i int32, leaf func(typ string) bool, attr, objField, memberField string) (string, bool) {
	var parts []string
	for steps := 0; steps < 64; steps++ {
		n := &a.t.Nodes[i]
		switch {
		case leaf(n.Type):
			parts = append(parts, a.t.Text(i))
			for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
				parts[l], parts[r] = parts[r], parts[l]
			}
			return strings.Join(parts, "."), true
		case n.Type == attr:
			m, o := a.t.ChildByField(i, memberField), a.t.ChildByField(i, objField)
			if m < 0 || o < 0 {
				return "", false
			}
			parts = append(parts, a.t.Text(m))
			i = o
		default:
			return "", false
		}
	}
	return "", false
}

// pos returns the 1-based line and column of node i.
func (a *ta) pos(i int32) (int, int) { return a.t.Pos(a.t.Nodes[i].Start) }
