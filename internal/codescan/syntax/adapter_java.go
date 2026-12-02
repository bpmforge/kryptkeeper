// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"context"
	"strings"
)

// Synthetic call paths for what no pattern can say: an adapter reads the
// shape of the code and rules name the result.
const (
	SynthTrustAll    = "$synthetic.java.trust_all_manager"
	SynthHostnameAll = "$synthetic.java.hostname_verifier_all"
)

var javaStmt = map[string]bool{
	"expression_statement": true, "local_variable_declaration": true, "field_declaration": true,
	"return_statement": true, "throw_statement": true, "assert_statement": true, "import_declaration": true,
	"explicit_constructor_invocation": true, "yield_statement": true, "constant_declaration": true,
	"if_statement": true, "while_statement": true, "for_statement": true, "enhanced_for_statement": true,
	"do_statement": true, "switch_expression": true, "try_statement": true, "try_with_resources_statement": true,
	"synchronized_statement": true, "catch_clause": true, "method_declaration": true, "constructor_declaration": true,
}

func javaLeaf(t string) bool {
	return t == "identifier" || t == "this" || t == "super" || t == "type_identifier"
}

// FromJavaTree turns a Java tree into facts, in source order.
func FromJavaTree(ctx context.Context, t *Tree) ([]Fact, error) {
	a := newTA(t)
	a.context = func(i int32) uint8 {
		if a.inThrowingArg(i, map[string]bool{"method_invocation": true}, map[string]bool{"lambda_expression": true, "class_body": true},
			a.calleeText("name")) {
			return CtxExpectError
		}
		return 0
	}
	a.isScope = func(typ string) bool {
		return typ == "class_declaration" || typ == "interface_declaration" || typ == "enum_declaration" ||
			typ == "record_declaration" || typ == "method_declaration" || typ == "constructor_declaration"
	}
	a.isStmt = func(typ string) bool { return javaStmt[typ] }
	a.name = func(i int32) string {
		if n := t.ChildByField(i, "name"); n >= 0 {
			return t.Text(n)
		}
		return ""
	}
	for i := range t.Nodes { // pass 1: scopes, statements and same-file constants
		a.classify(int32(i))
	}
	for i := range t.Nodes {
		if t.Nodes[i].Type == "variable_declarator" {
			a.javaConst(int32(i))
		}
	}
	for i := range t.Nodes {
		if i&0xfff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		a.javaNode(int32(i))
	}
	return a.facts, nil
}

// javaConst records `final T NAME = literal` so an argument that names it is
// read as the literal.
func (a *ta) javaConst(i int32) {
	t := a.t
	p := t.Nodes[i].Parent
	if p < 0 || (t.Nodes[p].Type != "field_declaration" && t.Nodes[p].Type != "local_variable_declaration") {
		return
	}
	final := false
	for _, c := range t.Children(p) {
		if t.Nodes[c].Type == "modifiers" && strings.Contains(" "+t.Text(c)+" ", " final ") {
			final = true
		}
	}
	name, val := t.ChildByField(i, "name"), t.ChildByField(i, "value")
	if !final || name < 0 || val < 0 {
		return
	}
	if arg := a.javaArg(val, 0); arg.IsConst() {
		a.setConst(t.Text(name), arg, i)
	}
}

func (a *ta) javaNode(i int32) {
	t := a.t
	n := &t.Nodes[i]
	switch n.Type {
	case "package_declaration":
		a.packageFact(i, "scoped_identifier", "identifier")
	case "import_declaration":
		a.javaImport(i)
	case "method_invocation":
		a.javaCall(i)
	case "object_creation_expression":
		a.javaNew(i)
	case "field_access":
		a.javaFieldAccess(i)
	case "assignment_expression":
		a.javaAssign(i)
	case "method_declaration":
		a.javaMethodDecl(i)
	case "lambda_expression":
		a.javaLambda(i)
	}
}

func (a *ta) javaImport(i int32) {
	t := a.t
	var path string
	star := false
	for _, c := range t.Children(i) {
		switch t.Nodes[c].Type {
		case "scoped_identifier", "identifier":
			path = t.Text(c)
		case "asterisk":
			star = true
		}
	}
	if path == "" {
		return
	}
	f := Fact{Kind: FactImport, Path: path}
	if star {
		f.Path += ".*"
	} else {
		f.Alias = lastSeg(path)
	}
	a.add(i, f)
}

func (a *ta) javaChain(i int32) (string, bool) {
	return a.chain(i, javaLeaf, "field_access", "object", "field")
}

func (a *ta) javaCall(i int32) {
	t := a.t
	name := t.ChildByField(i, "name")
	if name < 0 {
		return
	}
	path, recv := t.Text(name), ""
	if o := t.ChildByField(i, "object"); o >= 0 {
		c, ok := a.javaChain(o)
		if !ok {
			return // a call on a call result or a literal: the inner call has its own fact
		}
		path = c + "." + path
		if t.Nodes[o].Type == "identifier" {
			recv = c
		}
	}
	a.add(i, Fact{Kind: FactCall, Path: path, Args: a.javaArgs(t.ChildByField(i, "arguments")), Receiver: recv, AssignTo: a.assignTarget(i)})
}

func (a *ta) javaTypeName(i int32) string {
	t := a.t
	for steps := 0; i >= 0 && steps < 8; steps++ {
		switch t.Nodes[i].Type {
		case "type_identifier", "scoped_type_identifier", "identifier", "scoped_identifier":
			return strings.Join(strings.Fields(t.Text(i)), "")
		case "generic_type", "annotated_type":
			i = t.Nodes[i].FirstChild
			for i >= 0 && !t.Nodes[i].Named {
				i = t.Nodes[i].NextSibling
			}
		default:
			return ""
		}
	}
	return ""
}

func (a *ta) javaNew(i int32) {
	t := a.t
	typ := a.javaTypeName(t.ChildByField(i, "type"))
	if typ == "" {
		return
	}
	a.add(i, Fact{Kind: FactNew, Path: typ, Args: a.javaArgs(t.ChildByField(i, "arguments")), AssignTo: a.assignTarget(i)})
}

// javaFieldAccess emits a const fact for a qualified name used as a value:
// ssl.SSLContext.TLS, NoopHostnameVerifier.INSTANCE.
func (a *ta) javaFieldAccess(i int32) {
	t := a.t
	n := &t.Nodes[i]
	if n.Parent >= 0 {
		p := &t.Nodes[n.Parent]
		if n.Field == "object" && (p.Type == "field_access" || p.Type == "method_invocation") ||
			p.Type == "assignment_expression" && n.Field == "left" {
			return
		}
	}
	if c, ok := a.javaChain(i); ok && strings.Contains(c, ".") {
		a.add(i, Fact{Kind: FactConst, Path: c})
	}
}

func (a *ta) javaAssign(i int32) {
	t := a.t
	l, r := t.ChildByField(i, "left"), t.ChildByField(i, "right")
	if l < 0 || r < 0 || t.Nodes[l].Type != "field_access" || strings.TrimSpace(t.Text(t.ChildByField(i, "operator"))) != "=" {
		return
	}
	c, ok := a.javaChain(l)
	if !ok {
		return
	}
	v := a.javaArg(r, 0)
	a.add(i, Fact{Kind: FactField, Path: c, Value: &v})
}

func (a *ta) javaArgs(list int32) []Arg {
	if list < 0 {
		return nil
	}
	var out []Arg
	for _, c := range a.t.Children(list) {
		if n := &a.t.Nodes[c]; n.Named && n.Type != "line_comment" && n.Type != "block_comment" {
			out = append(out, a.javaArg(c, 0))
		}
	}
	return out
}

func (a *ta) javaArg(i int32, depth int) Arg {
	t := a.t
	n := &t.Nodes[i]
	if depth > 8 {
		return Arg{Kind: KindOther}
	}
	switch n.Type {
	case "string_literal":
		raw := t.Text(i)
		if strings.HasPrefix(raw, `"""`) && len(raw) >= 6 {
			raw = strings.TrimPrefix(strings.TrimSpace(raw[3:len(raw)-3]), "\n")
		} else if len(raw) >= 2 {
			raw = raw[1 : len(raw)-1]
		}
		return Arg{Kind: KindString, Text: unescape(raw)}
	case "character_literal":
		raw := t.Text(i)
		if len(raw) >= 2 {
			return Arg{Kind: KindString, Text: unescape(raw[1 : len(raw)-1])}
		}
	case "decimal_integer_literal", "hex_integer_literal", "octal_integer_literal", "binary_integer_literal":
		return intArg(t.Text(i))
	case "true", "false":
		return Arg{Kind: KindBool, Text: n.Type}
	case "null_literal":
		return Arg{Kind: KindNull, Text: "null"}
	case "identifier", "field_access":
		if c, ok := a.javaChain(i); ok {
			return a.resolve(Arg{Kind: KindIdent, Text: c}, i)
		}
	case "lambda_expression", "method_reference":
		return Arg{Kind: KindLambda}
	case "parenthesized_expression":
		if c := firstNamed(t, i); c >= 0 {
			return a.javaArg(c, depth+1)
		}
	case "cast_expression":
		if c := t.ChildByField(i, "value"); c >= 0 {
			return a.javaArg(c, depth+1)
		}
	case "unary_expression":
		if c := t.ChildByField(i, "operand"); c >= 0 && strings.HasPrefix(t.Text(i), "-") {
			if v := a.javaArg(c, depth+1); v.Kind == KindInt {
				return Arg{Kind: KindInt, Text: "-" + v.Text}
			}
		}
	case "binary_expression":
		l, r := t.ChildByField(i, "left"), t.ChildByField(i, "right")
		if l >= 0 && r >= 0 && strings.TrimSpace(t.Text(t.ChildByField(i, "operator"))) == "+" {
			x, y := a.javaArg(l, depth+1), a.javaArg(r, depth+1)
			if x.Kind == KindString && y.Kind == KindString {
				return Arg{Kind: KindString, Text: x.Text + y.Text}
			}
		}
	case "array_creation_expression":
		if el := t.ChildByField(i, "type"); el >= 0 && t.Text(el) == "byte" {
			init := t.ChildByField(i, "value")
			if init < 0 || a.allLiteral(init) {
				return Arg{Kind: KindBytes}
			}
		}
	case "array_initializer":
		if a.allLiteral(i) {
			return Arg{Kind: KindBytes}
		}
	case "method_invocation":
		o, nm := t.ChildByField(i, "object"), t.ChildByField(i, "name")
		if o >= 0 && nm >= 0 && t.Text(nm) == "getBytes" && t.Nodes[o].Type == "string_literal" {
			s := a.javaArg(o, depth+1)
			return Arg{Kind: KindBytes, Text: s.Text}
		}
	}
	return Arg{Kind: KindOther}
}

func firstNamed(t *Tree, i int32) int32 {
	for c := t.Nodes[i].FirstChild; c >= 0; c = t.Nodes[c].NextSibling {
		if t.Nodes[c].Named && t.Nodes[c].Type != "line_comment" && t.Nodes[c].Type != "block_comment" {
			return c
		}
	}
	return -1
}

// allLiteral reports whether every element of an array initializer is a literal.
func (a *ta) allLiteral(init int32) bool {
	for _, c := range a.t.Children(init) {
		n := &a.t.Nodes[c]
		if !n.Named || n.Type == "line_comment" || n.Type == "block_comment" {
			continue
		}
		if !a.javaArg(c, 1).IsConst() {
			return false
		}
	}
	return true
}

// assignTarget names the variable a call or constructor result is stored in,
// looking through a chain on the result, parentheses and casts.
func (a *ta) assignTarget(i int32) string {
	t := a.t
	for steps := 0; steps < 16; steps++ {
		p := t.Nodes[i].Parent
		if p < 0 {
			return ""
		}
		switch pt := t.Nodes[p].Type; {
		case pt == "parenthesized_expression" || pt == "cast_expression",
			pt == "method_invocation" && t.Nodes[i].Field == "object":
			i = p
		case pt == "variable_declarator" && t.Nodes[i].Field == "value":
			if n := t.ChildByField(p, "name"); n >= 0 {
				return t.Text(n)
			}
			return ""
		case pt == "assignment_expression" && t.Nodes[i].Field == "right":
			return lastSeg(t.Text(t.ChildByField(p, "left")))
		default:
			return ""
		}
	}
	return ""
}

// javaMethodDecl finds the two shapes that disable TLS checks without a
// distinctive call: a trust manager that checks nothing and a hostname
// verifier that returns true.
func (a *ta) javaMethodDecl(i int32) {
	t := a.t
	name, body := t.ChildByField(i, "name"), t.ChildByField(i, "body")
	if name < 0 || body < 0 {
		return
	}
	switch t.Text(name) {
	case "checkServerTrusted":
		if a.codeless(body) {
			a.add(name, Fact{Kind: FactCall, Path: SynthTrustAll})
		}
	case "verify":
		if a.returnsTrue(body) && a.implementsVerifier(i) {
			a.add(name, Fact{Kind: FactCall, Path: SynthHostnameAll})
		}
	}
}

// codeless reports whether a block holds no statement.
func (a *ta) codeless(block int32) bool {
	for _, c := range a.t.Children(block) {
		if n := &a.t.Nodes[c]; n.Named && n.Type != "line_comment" && n.Type != "block_comment" {
			return false
		}
	}
	return true
}

func (a *ta) returnsTrue(block int32) bool {
	var stmts []int32
	for _, c := range a.t.Children(block) {
		if n := &a.t.Nodes[c]; n.Named && n.Type != "line_comment" && n.Type != "block_comment" {
			stmts = append(stmts, c)
		}
	}
	if len(stmts) != 1 || a.t.Nodes[stmts[0]].Type != "return_statement" {
		return false
	}
	v := firstNamed(a.t, stmts[0])
	return v >= 0 && a.t.Nodes[v].Type == "true"
}

// implementsVerifier is true when the method sits in a class that names
// HostnameVerifier: an anonymous `new HostnameVerifier() {...}` or a class
// declared to implement it.
func (a *ta) implementsVerifier(method int32) bool {
	t := a.t
	body := t.Nodes[method].Parent
	if body < 0 {
		return false
	}
	owner := t.Nodes[body].Parent
	if owner < 0 {
		return false
	}
	switch t.Nodes[owner].Type {
	case "object_creation_expression":
		return strings.HasSuffix(a.javaTypeName(t.ChildByField(owner, "type")), "HostnameVerifier")
	case "class_declaration":
		if s := t.ChildByField(owner, "interfaces"); s >= 0 {
			return strings.Contains(t.Text(s), "HostnameVerifier")
		}
	}
	return false
}

// javaLambda finds `(host, session) -> true` handed to a hostname-verifier setter.
func (a *ta) javaLambda(i int32) {
	t := a.t
	body := t.ChildByField(i, "body")
	if body < 0 || t.Nodes[body].Type != "true" {
		return
	}
	p := t.Nodes[i].Parent
	for steps := 0; p >= 0 && steps < 4; steps++ {
		switch t.Nodes[p].Type {
		case "argument_list":
			if call := t.Nodes[p].Parent; call >= 0 && t.Nodes[call].Type == "method_invocation" {
				if nm := t.ChildByField(call, "name"); nm >= 0 && strings.Contains(strings.ToLower(t.Text(nm)), "hostnameverifier") {
					a.add(i, Fact{Kind: FactCall, Path: SynthHostnameAll})
				}
			}
			return
		case "variable_declarator", "assignment_expression", "local_variable_declaration", "field_declaration":
			if strings.Contains(strings.ToLower(t.Text(p)), "verifier") || strings.Contains(strings.ToLower(t.Text(t.Nodes[p].Parent)), "hostnameverifier") {
				a.add(i, Fact{Kind: FactCall, Path: SynthHostnameAll})
			}
			return
		}
		p = t.Nodes[p].Parent
	}
}

// packageFact records a package declaration's dotted name from its first child
// of one of the given types.
func (a *ta) packageFact(i int32, types ...string) {
	for _, c := range a.t.Children(i) {
		for _, ty := range types {
			if a.t.Nodes[c].Type == ty {
				a.add(i, Fact{Kind: FactPackage, Path: strings.ReplaceAll(a.t.Text(c), " ", "")})
				return
			}
		}
	}
}
