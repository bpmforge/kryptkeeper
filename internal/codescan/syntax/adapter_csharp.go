// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"context"
	"strings"
)

// SynthTrustAllCallback is a lambda or anonymous method with the four
// parameters of a certificate validation callback that only returns true.
const SynthTrustAllCallback = "$synthetic.csharp.trust_all_callback"

var csStmt = map[string]bool{
	"expression_statement": true, "local_declaration_statement": true, "field_declaration": true, "return_statement": true,
	"throw_statement": true, "using_directive": true, "if_statement": true, "while_statement": true, "for_statement": true,
	"foreach_statement": true, "do_statement": true, "switch_statement": true, "try_statement": true, "using_statement": true,
	"lock_statement": true, "method_declaration": true, "constructor_declaration": true, "property_declaration": true,
	"local_function_statement": true, "yield_statement": true, "catch_clause": true,
}

// csBytesFn are the last segments of calls that turn a constant into bytes.
var csBytesFn = map[string]bool{"GetBytes": true, "FromBase64String": true, "FromHexString": true}

func csLeaf(t string) bool {
	return t == "identifier" || t == "predefined_type" || t == "this" || t == "base"
}

// FromCSharpTree turns a C# tree into facts, in source order.
func FromCSharpTree(ctx context.Context, t *Tree) ([]Fact, error) {
	a := newTA(t)
	a.context = func(i int32) uint8 {
		if a.inThrowingArg(i, map[string]bool{"invocation_expression": true},
			map[string]bool{"lambda_expression": true, "anonymous_method_expression": true}, a.calleeText("function")) {
			return CtxExpectError
		}
		return 0
	}
	a.isScope = func(typ string) bool {
		switch typ {
		case "class_declaration", "struct_declaration", "interface_declaration", "enum_declaration", "record_declaration",
			"record_struct_declaration", "method_declaration", "constructor_declaration", "local_function_statement":
			return true
		}
		return false
	}
	a.isStmt = func(typ string) bool { return csStmt[typ] }
	a.name = func(i int32) string {
		if n := t.ChildByField(i, "name"); n >= 0 {
			return t.Text(n)
		}
		return ""
	}
	for i := range t.Nodes {
		a.classify(int32(i))
	}
	for i := range t.Nodes {
		if t.Nodes[i].Type == "variable_declarator" {
			a.csConst(int32(i))
		}
	}
	for i := range t.Nodes {
		if i&0xfff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		a.csNode(int32(i))
	}
	return a.facts, nil
}

// csConst records `const T NAME = literal` and `static readonly T NAME = literal`.
func (a *ta) csConst(i int32) {
	t := a.t
	vd := t.Nodes[i].Parent
	if vd < 0 || t.Nodes[vd].Parent < 0 {
		return
	}
	decl := t.Nodes[vd].Parent
	if typ := t.Nodes[decl].Type; typ != "field_declaration" && typ != "local_declaration_statement" {
		return
	}
	ok := false
	for _, c := range t.Children(decl) {
		if t.Nodes[c].Type == "modifier" {
			if m := t.Text(c); m == "const" || m == "readonly" {
				ok = true
			}
		}
	}
	name := t.ChildByField(i, "name")
	if !ok || name < 0 {
		return
	}
	if val := lastNamed(t, i); val >= 0 && val != name {
		if arg := a.csArg(val, 0); arg.IsConst() {
			a.setConst(t.Text(name), arg, i)
		}
	}
}

func lastNamed(t *Tree, i int32) int32 {
	last := int32(-1)
	for c := t.Nodes[i].FirstChild; c >= 0; c = t.Nodes[c].NextSibling {
		if t.Nodes[c].Named && t.Nodes[c].Type != "comment" {
			last = c
		}
	}
	return last
}

func (a *ta) csNode(i int32) {
	switch a.t.Nodes[i].Type {
	case "namespace_declaration", "file_scoped_namespace_declaration":
		if n := a.t.ChildByField(i, "name"); n >= 0 {
			a.add(i, Fact{Kind: FactPackage, Path: a.csName(n)})
		}
	case "using_directive":
		a.csUsing(i)
	case "invocation_expression":
		a.csCall(i)
	case "object_creation_expression":
		a.csNew(i)
	case "member_access_expression":
		a.csValue(i)
	case "assignment_expression":
		a.csAssign(i)
	case "lambda_expression", "anonymous_method_expression":
		a.csLambda(i)
	}
}

// csName reads an identifier, qualified or generic name without its type
// arguments.
func (a *ta) csName(i int32) string {
	t := a.t
	switch t.Nodes[i].Type {
	case "identifier":
		return t.Text(i)
	case "generic_name":
		if c := firstNamed(t, i); c >= 0 {
			return t.Text(c)
		}
	case "qualified_name":
		q, n := t.ChildByField(i, "qualifier"), t.ChildByField(i, "name")
		if q >= 0 && n >= 0 {
			if l := a.csName(q); l != "" {
				if r := a.csName(n); r != "" {
					return l + "." + r
				}
			}
		}
	}
	return ""
}

func (a *ta) csUsing(i int32) {
	t := a.t
	var alias, target int32 = -1, -1
	for _, c := range t.Children(i) {
		n := &t.Nodes[c]
		switch {
		case !n.Named:
			if t.Text(c) == "static" {
				return
			}
		case n.Field == "name":
			alias = c
		case n.Type == "identifier" || n.Type == "qualified_name":
			target = c
		}
	}
	if target < 0 {
		return
	}
	p := a.csName(target)
	if p == "" {
		return
	}
	if alias >= 0 {
		a.add(i, Fact{Kind: FactImport, Path: p, Alias: t.Text(alias)})
		return
	}
	a.add(i, Fact{Kind: FactImport, Path: p + ".*"})
}

// csChain reads an identifier chain through member access, generic names,
// conditional access and parentheses.
func (a *ta) csChain(i int32) (string, bool) {
	t := a.t
	var parts []string
	for steps := 0; steps < 64; steps++ {
		switch n := &t.Nodes[i]; {
		case csLeaf(n.Type) || n.Type == "generic_name":
			parts = append(parts, a.csHead(i))
			for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
				parts[l], parts[r] = parts[r], parts[l]
			}
			return strings.Join(parts, "."), true
		case n.Type == "member_access_expression":
			nm, o := t.ChildByField(i, "name"), t.ChildByField(i, "expression")
			if nm < 0 {
				return "", false
			}
			parts = append(parts, a.csName(nm))
			if o < 0 { // this.x and base.x keep the keyword as an anonymous child
				if c := n.FirstChild; c >= 0 && (t.Text(c) == "this" || t.Text(c) == "base") {
					parts = append(parts, t.Text(c))
					for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
						parts[l], parts[r] = parts[r], parts[l]
					}
					return strings.Join(parts, "."), true
				}
				return "", false
			}
			i = o
		case n.Type == "conditional_access_expression":
			cond := t.ChildByField(i, "condition")
			b := lastNamed(t, i)
			if cond < 0 || b < 0 || t.Nodes[b].Type != "member_binding_expression" {
				return "", false
			}
			nm := t.ChildByField(b, "name")
			if nm < 0 {
				return "", false
			}
			parts = append(parts, a.csName(nm))
			i = cond
		case n.Type == "parenthesized_expression":
			c := firstNamed(t, i)
			if c < 0 {
				return "", false
			}
			i = c
		default:
			return "", false
		}
	}
	return "", false
}

func (a *ta) csHead(i int32) string {
	if a.t.Nodes[i].Type == "generic_name" {
		return a.csName(i)
	}
	return a.t.Text(i)
}

func csReceiver(path string) string {
	if strings.Count(path, ".") != 1 || notReceiver[firstOf(path)] || firstOf(path) == "base" {
		return ""
	}
	return firstOf(path)
}

func (a *ta) csCall(i int32) {
	t := a.t
	fn := t.ChildByField(i, "function")
	if fn < 0 {
		return
	}
	path, ok := a.csChain(fn)
	if !ok {
		return
	}
	a.add(i, Fact{Kind: FactCall, Path: path, Args: a.csArgs(t.ChildByField(i, "arguments")), Receiver: csReceiver(path), AssignTo: a.csAssignTarget(i)})
}

func (a *ta) csNew(i int32) {
	t := a.t
	ty := t.ChildByField(i, "type")
	if ty < 0 {
		return
	}
	typ := a.csName(ty)
	if typ == "" {
		return
	}
	target := a.csAssignTarget(i)
	a.add(i, Fact{Kind: FactNew, Path: typ, Args: a.csArgs(t.ChildByField(i, "arguments")), AssignTo: target})
	// new T { Key = k } assigns properties the way t.Key = k does; the lexer
	// path does not read initialisers.
	init := t.ChildByField(i, "initializer")
	if init < 0 || target == "" {
		return
	}
	for _, c := range t.Children(init) {
		if t.Nodes[c].Type != "assignment_expression" {
			continue
		}
		l, r := t.ChildByField(c, "left"), t.ChildByField(c, "right")
		if l < 0 || r < 0 || t.Nodes[l].Type != "identifier" {
			continue
		}
		v := a.csArg(r, 0)
		a.add(c, Fact{Kind: FactCall, Path: target + ".set_" + t.Text(l), Args: []Arg{v}, Receiver: target})
	}
}

// csValue emits a const fact for a dotted value such as CipherMode.ECB.
func (a *ta) csValue(i int32) {
	t := a.t
	n := &t.Nodes[i]
	if n.Parent >= 0 {
		p := &t.Nodes[n.Parent]
		if n.Field == "expression" && p.Type == "member_access_expression" || n.Field == "function" && p.Type == "invocation_expression" ||
			n.Field == "left" && p.Type == "assignment_expression" || p.Type == "conditional_access_expression" && n.Field == "condition" {
			return
		}
	}
	if c, ok := a.csChain(i); ok && strings.Contains(c, ".") && !notReceiver[firstOf(c)] && firstOf(c) != "base" {
		a.add(i, Fact{Kind: FactConst, Path: c})
	}
}

// csAssign emits a field fact for `a.b = v` and `a.b += v`, and for a
// two-segment target also the property setter call `a.set_b(v)`, so a method
// pattern can name the receiver's type (Aes#set_Key).
func (a *ta) csAssign(i int32) {
	t := a.t
	l, r := t.ChildByField(i, "left"), t.ChildByField(i, "right")
	if l < 0 || r < 0 || t.Nodes[l].Type != "member_access_expression" {
		return
	}
	if op := strings.TrimSpace(t.Text(t.ChildByField(i, "operator"))); op != "=" && op != "+=" {
		return
	}
	c, ok := a.csChain(l)
	if !ok {
		return
	}
	v := a.csArg(r, 0)
	a.add(i, Fact{Kind: FactField, Path: c, Value: &v, Args: []Arg{v}})
	if recv := csReceiver(c); recv != "" {
		a.add(i, Fact{Kind: FactCall, Path: recv + ".set_" + lastSeg(c), Args: []Arg{v}, Receiver: recv})
	}
}

// csLambda finds the callback that accepts every certificate: four
// parameters and a body that only returns true.
func (a *ta) csLambda(i int32) {
	t := a.t
	anon := t.Nodes[i].Type == "anonymous_method_expression"
	if anon {
		if p := t.Nodes[i].Parent; p < 0 || !csCallbackContext(t.Nodes[p].Type) {
			return
		}
	}
	params := 0
	hasList := false
	for _, c := range t.Children(i) {
		if t.Nodes[c].Type == "parameter_list" {
			hasList = true
			for _, p := range t.Children(c) {
				if t.Nodes[p].Type == "parameter" {
					params++
				}
			}
		}
	}
	if anon && !hasList {
		params = 4
	}
	if params != 4 {
		return
	}
	body := t.ChildByField(i, "body")
	if body < 0 && anon {
		body = lastNamed(t, i)
	}
	if body >= 0 && a.returnsTrueOnly(body) {
		a.add(i, Fact{Kind: FactCall, Path: SynthTrustAllCallback})
	}
}

func csCallbackContext(parent string) bool {
	return parent == "assignment_expression" || parent == "argument" || parent == "variable_declarator" || parent == "equals_value_clause"
}

// returnsTrueOnly is true for `true` and for a block whose one statement is
// `return true;`.
func (a *ta) returnsTrueOnly(body int32) bool {
	t := a.t
	switch t.Nodes[body].Type {
	case "boolean_literal":
		return t.Text(body) == "true"
	case "block":
		var stmts []int32
		for _, c := range t.Children(body) {
			if jsNamed(t, c) {
				stmts = append(stmts, c)
			}
		}
		if len(stmts) != 1 || t.Nodes[stmts[0]].Type != "return_statement" {
			return false
		}
		v := firstNamedJS(t, stmts[0])
		return v >= 0 && t.Nodes[v].Type == "boolean_literal" && t.Text(v) == "true"
	}
	return false
}

func (a *ta) csArgs(list int32) []Arg {
	if list < 0 || a.t.Nodes[list].Type != "argument_list" {
		return nil
	}
	var out []Arg
	for _, c := range a.t.Children(list) {
		if a.t.Nodes[c].Type != "argument" {
			continue
		}
		if a.t.ChildByField(c, "name") >= 0 { // a named argument is not read
			out = append(out, Arg{Kind: KindOther})
			continue
		}
		if e := lastNamed(a.t, c); e >= 0 {
			out = append(out, a.csArg(e, 0))
		} else {
			out = append(out, Arg{Kind: KindOther})
		}
	}
	return out
}

func (a *ta) csString(i int32) string {
	raw := a.t.Text(i)
	switch a.t.Nodes[i].Type {
	case "verbatim_string_literal":
		raw = strings.TrimPrefix(raw, "@")
		if len(raw) >= 2 {
			raw = raw[1 : len(raw)-1]
		}
		return strings.ReplaceAll(raw, `""`, `"`)
	}
	raw = strings.TrimPrefix(raw, "$")
	if len(raw) >= 2 {
		raw = raw[1 : len(raw)-1]
	}
	return unescape(raw)
}

func (a *ta) csArg(i int32, depth int) Arg {
	t := a.t
	if depth > 8 {
		return Arg{Kind: KindOther}
	}
	switch n := &t.Nodes[i]; n.Type {
	case "string_literal", "verbatim_string_literal", "character_literal":
		if n.Type == "character_literal" {
			raw := t.Text(i)
			if len(raw) >= 2 {
				return Arg{Kind: KindString, Text: unescape(raw[1 : len(raw)-1])}
			}
			return Arg{Kind: KindOther}
		}
		return Arg{Kind: KindString, Text: a.csString(i)}
	case "interpolated_string_expression":
		for _, c := range t.Children(i) {
			if t.Nodes[c].Type == "interpolation" {
				return Arg{Kind: KindOther}
			}
		}
		return Arg{Kind: KindString, Text: a.csString(i)}
	case "integer_literal":
		return intArg(strings.ToLower(t.Text(i)))
	case "boolean_literal":
		return Arg{Kind: KindBool, Text: t.Text(i)}
	case "null_literal":
		return Arg{Kind: KindNull, Text: "null"}
	case "identifier", "member_access_expression":
		if c, ok := a.csChain(i); ok {
			return a.resolve(Arg{Kind: KindIdent, Text: c}, i)
		}
	case "lambda_expression", "anonymous_method_expression":
		return Arg{Kind: KindLambda}
	case "parenthesized_expression":
		if c := firstNamed(t, i); c >= 0 {
			return a.csArg(c, depth+1)
		}
	case "cast_expression":
		if c := t.ChildByField(i, "value"); c >= 0 {
			return a.csArg(c, depth+1)
		}
	case "prefix_unary_expression":
		if c := lastNamed(t, i); c >= 0 && strings.HasPrefix(t.Text(i), "-") {
			if v := a.csArg(c, depth+1); v.Kind == KindInt {
				return Arg{Kind: KindInt, Text: "-" + v.Text}
			}
		}
	case "binary_expression":
		l, r := t.ChildByField(i, "left"), t.ChildByField(i, "right")
		if l >= 0 && r >= 0 && strings.TrimSpace(t.Text(t.ChildByField(i, "operator"))) == "+" {
			x, y := a.csArg(l, depth+1), a.csArg(r, depth+1)
			if x.Kind == KindString && y.Kind == KindString {
				return Arg{Kind: KindString, Text: x.Text + y.Text}
			}
		}
	case "array_creation_expression":
		if ty := t.ChildByField(i, "type"); ty >= 0 {
			if el := firstNamed(t, ty); el >= 0 && t.Text(el) == "byte" {
				init := int32(-1)
				for _, c := range t.Children(i) {
					if t.Nodes[c].Type == "initializer_expression" {
						init = c
					}
				}
				if init < 0 || a.csAllLiteral(init) {
					return Arg{Kind: KindBytes}
				}
			}
		}
	case "invocation_expression":
		if fn := t.ChildByField(i, "function"); fn >= 0 {
			if c, ok := a.csChain(fn); ok && csBytesFn[lastSeg(c)] {
				args := a.csArgs(t.ChildByField(i, "arguments"))
				if len(args) > 0 && args[0].Kind == KindString {
					return Arg{Kind: KindBytes, Text: args[0].Text}
				}
			}
		}
	}
	return Arg{Kind: KindOther}
}

func (a *ta) csAllLiteral(init int32) bool {
	for _, c := range a.t.Children(init) {
		if !jsNamed(a.t, c) {
			continue
		}
		if !a.csArg(c, 1).IsConst() {
			return false
		}
	}
	return true
}

// csAssignTarget names the variable a call or constructor result is stored in,
// looking through a chain on the result, parentheses and casts.
func (a *ta) csAssignTarget(i int32) string {
	t := a.t
	for steps := 0; steps < 16; steps++ {
		p := t.Nodes[i].Parent
		if p < 0 {
			return ""
		}
		switch pt := t.Nodes[p].Type; {
		case pt == "parenthesized_expression" || pt == "cast_expression" || pt == "await_expression" || pt == "equals_value_clause",
			pt == "member_access_expression" && t.Nodes[i].Field == "expression",
			pt == "invocation_expression" && t.Nodes[i].Field == "function":
			i = p
		case pt == "variable_declarator":
			if n := t.ChildByField(p, "name"); n >= 0 && n != i {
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
