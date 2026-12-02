// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"context"
	"strings"
)

// SynthNodeTLSOff is the fact for `process.env.NODE_TLS_REJECT_UNAUTHORIZED =
// "0"`: a global, so no field pattern can name it (patterns need an import).
const SynthNodeTLSOff = "$synthetic.js.node_tls_reject_unauthorized_off"

var jsStmt = map[string]bool{
	"expression_statement": true, "lexical_declaration": true, "variable_declaration": true, "return_statement": true,
	"throw_statement": true, "import_statement": true, "export_statement": true, "if_statement": true,
	"while_statement": true, "for_statement": true, "for_in_statement": true, "do_statement": true,
	"switch_statement": true, "try_statement": true, "function_declaration": true, "generator_function_declaration": true,
	"class_declaration": true, "method_definition": true, "public_field_definition": true, "field_definition": true,
	"catch_clause": true,
}

// jsBuiltin are the Node modules whose bare name means node:<name>.
var jsBuiltin = map[string]bool{"crypto": true, "tls": true, "https": true, "http": true, "http2": true}

// jsModule normalises a module specifier so `require('crypto')` and
// `import 'node:crypto'` name the same module.
func jsModule(s string) string {
	s = strings.TrimSpace(s)
	if jsBuiltin[s] {
		return "node:" + s
	}
	return s
}

// jsBytesFn are the calls whose constant argument makes a constant byte string.
var jsBytesFn = map[string]bool{"Buffer.from": true, "Buffer.alloc": true, "Uint8Array.from": true}

func jsBytesNew(path string) bool { return path == "Uint8Array" || path == "Buffer" }

func jsNamed(t *Tree, c int32) bool { return t.Nodes[c].Named && t.Nodes[c].Type != "comment" }

// FromJSTree turns a JavaScript or TypeScript tree into facts, in source order.
func FromJSTree(ctx context.Context, t *Tree) ([]Fact, error) {
	a := newTA(t)
	a.context = func(i int32) uint8 {
		if a.inThrowingArg(i, map[string]bool{"call_expression": true},
			map[string]bool{"arrow_function": true, "function_expression": true, "function": true}, a.calleeText("function")) {
			return CtxExpectError
		}
		return 0
	}
	a.isScope = func(typ string) bool {
		switch typ {
		case "class_declaration", "class", "function_declaration", "generator_function_declaration", "function_expression",
			"generator_function", "function", "arrow_function", "method_definition":
			return true
		}
		return false
	}
	a.isStmt = func(typ string) bool { return jsStmt[typ] }
	a.name = func(i int32) string {
		if n := t.ChildByField(i, "name"); n >= 0 {
			return t.Text(n)
		}
		p := t.Nodes[i].Parent
		if p < 0 {
			return ""
		}
		switch t.Nodes[p].Type {
		case "variable_declarator":
			if n := t.ChildByField(p, "name"); n >= 0 && t.Nodes[n].Type == "identifier" {
				return t.Text(n)
			}
		case "pair":
			if n := t.ChildByField(p, "key"); n >= 0 && t.Nodes[n].Type == "property_identifier" {
				return t.Text(n)
			}
		case "assignment_expression":
			if l := t.ChildByField(p, "left"); l >= 0 {
				return lastSeg(t.Text(l))
			}
		}
		return ""
	}
	for i := range t.Nodes {
		a.classify(int32(i))
	}
	for i := range t.Nodes {
		if t.Nodes[i].Type == "variable_declarator" {
			a.jsConst(int32(i))
		}
	}
	for i := range t.Nodes {
		if i&0xfff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		a.jsNode(int32(i))
	}
	return a.facts, nil
}

// jsConst records a module-level `const NAME = literal`.
func (a *ta) jsConst(i int32) {
	t := a.t
	p := t.Nodes[i].Parent
	if p < 0 || t.Nodes[p].Type != "lexical_declaration" || t.Nodes[p].Parent < 0 {
		return
	}
	g := t.Nodes[p].Parent
	if t.Nodes[g].Type == "export_statement" && t.Nodes[g].Parent >= 0 {
		g = t.Nodes[g].Parent
	}
	if t.Nodes[g].Type != "program" || t.Text(t.Nodes[p].FirstChild) != "const" {
		return
	}
	name, val := t.ChildByField(i, "name"), t.ChildByField(i, "value")
	if name < 0 || val < 0 || t.Nodes[name].Type != "identifier" {
		return
	}
	if arg := a.jsArg(val, 0); arg.IsConst() {
		a.setConst(t.Text(name), arg, -1)
	}
}

func (a *ta) jsNode(i int32) {
	switch a.t.Nodes[i].Type {
	case "import_statement":
		a.jsImport(i)
	case "variable_declarator":
		a.jsRequireDecl(i)
	case "call_expression":
		a.jsCall(i)
	case "new_expression":
		a.jsNew(i)
	case "member_expression", "subscript_expression":
		a.jsValue(i)
	case "assignment_expression":
		a.jsAssign(i)
	case "pair":
		a.jsPair(i)
	}
}

// jsStr reads a string node, without its quotes.
func (a *ta) jsStr(i int32) string {
	raw := a.t.Text(i)
	if len(raw) >= 2 {
		raw = raw[1 : len(raw)-1]
	}
	return unescape(raw)
}

func (a *ta) jsImport(i int32) {
	t := a.t
	src := t.ChildByField(i, "source")
	clauses := 0
	for _, c := range t.Children(i) {
		switch t.Nodes[c].Type {
		case "import_clause":
			clauses++
			if src < 0 {
				continue
			}
			mod := jsModule(a.jsStr(src))
			for _, d := range t.Children(c) {
				switch t.Nodes[d].Type {
				case "identifier":
					a.add(i, Fact{Kind: FactImport, Path: mod, Alias: t.Text(d)})
				case "namespace_import":
					if id := firstNamed(t, d); id >= 0 {
						a.add(i, Fact{Kind: FactImport, Path: mod, Alias: t.Text(id)})
					}
				case "named_imports":
					for _, s := range t.Children(d) {
						if t.Nodes[s].Type != "import_specifier" {
							continue
						}
						n, al := t.ChildByField(s, "name"), t.ChildByField(s, "alias")
						if n < 0 {
							continue
						}
						name, alias := t.Text(n), t.Text(n)
						if al >= 0 {
							alias = t.Text(al)
						}
						p := mod + "." + name
						if name == "default" {
							p = mod
						}
						a.add(i, Fact{Kind: FactImport, Path: p, Alias: alias})
					}
				}
			}
		case "import_require_clause": // import x = require('m')
			clauses++
			id, s := firstNamed(t, c), t.ChildByField(c, "source")
			if id >= 0 && s >= 0 && t.Nodes[id].Type == "identifier" {
				a.add(i, Fact{Kind: FactImport, Path: jsModule(a.jsStr(s)), Alias: t.Text(id)})
			}
		}
	}
	if clauses == 0 && src >= 0 {
		a.add(i, Fact{Kind: FactImport, Path: jsModule(a.jsStr(src))})
	}
}

// jsChain reads an identifier chain, looking through TypeScript wrappers,
// optional chaining, string subscripts and a require() call at its root.
// rooted is true when the chain starts at require('module').
func (a *ta) jsChain(i int32) (path string, rooted, ok bool) {
	t := a.t
	var parts []string
	for steps := 0; steps < 64; steps++ {
		switch n := &t.Nodes[i]; n.Type {
		case "identifier", "this", "super":
			parts = append(parts, t.Text(i))
		case "member_expression":
			p, o := t.ChildByField(i, "property"), t.ChildByField(i, "object")
			if p < 0 || o < 0 {
				return "", false, false
			}
			parts = append(parts, t.Text(p))
			i = o
			continue
		case "subscript_expression":
			ix, o := t.ChildByField(i, "index"), t.ChildByField(i, "object")
			if ix < 0 || o < 0 || t.Nodes[ix].Type != "string" {
				return "", false, false
			}
			parts = append(parts, a.jsStr(ix))
			i = o
			continue
		case "parenthesized_expression", "non_null_expression", "as_expression", "satisfies_expression", "type_assertion":
			c := a.jsInner(i)
			if c < 0 {
				return "", false, false
			}
			i = c
			continue
		case "call_expression":
			mod, good := a.jsRequireArg(i)
			if !good {
				return "", false, false
			}
			parts, rooted = append(parts, mod), true
		default:
			return "", false, false
		}
		for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
			parts[l], parts[r] = parts[r], parts[l]
		}
		return strings.Join(parts, "."), rooted, true
	}
	return "", false, false
}

// jsInner is the expression a wrapper node wraps.
func (a *ta) jsInner(i int32) int32 {
	t := a.t
	if t.Nodes[i].Type == "type_assertion" {
		last := int32(-1)
		for _, c := range t.Children(i) {
			if jsNamed(t, c) {
				last = c
			}
		}
		return last
	}
	for c := t.Nodes[i].FirstChild; c >= 0; c = t.Nodes[c].NextSibling {
		if jsNamed(t, c) {
			return c
		}
	}
	return -1
}

// jsRequireArg returns the normalised module of `require('m')`.
func (a *ta) jsRequireArg(call int32) (string, bool) {
	t := a.t
	fn, args := t.ChildByField(call, "function"), t.ChildByField(call, "arguments")
	if fn < 0 || args < 0 || t.Nodes[fn].Type != "identifier" || t.Text(fn) != "require" {
		return "", false
	}
	s := firstNamedJS(t, args)
	if s < 0 || t.Nodes[s].Type != "string" {
		return "", false
	}
	return jsModule(a.jsStr(s)), true
}

func firstNamedJS(t *Tree, i int32) int32 {
	for c := t.Nodes[i].FirstChild; c >= 0; c = t.Nodes[c].NextSibling {
		if jsNamed(t, c) {
			return c
		}
	}
	return -1
}

// jsRequireDecl turns `const x = require('m')`, `const {a, b: c} = require('m')`
// and `const f = require('m').f` into import facts.
func (a *ta) jsRequireDecl(i int32) {
	t := a.t
	name, val := t.ChildByField(i, "name"), t.ChildByField(i, "value")
	if name < 0 || val < 0 {
		return
	}
	base, rooted, ok := a.jsChain(val)
	if !ok || !rooted {
		return
	}
	switch t.Nodes[name].Type {
	case "identifier":
		a.add(i, Fact{Kind: FactImport, Path: base, Alias: t.Text(name)})
	case "object_pattern":
		for _, c := range t.Children(name) {
			switch t.Nodes[c].Type {
			case "shorthand_property_identifier_pattern":
				a.add(i, Fact{Kind: FactImport, Path: base + "." + t.Text(c), Alias: t.Text(c)})
			case "pair_pattern":
				k, v := t.ChildByField(c, "key"), t.ChildByField(c, "value")
				if k >= 0 && v >= 0 && t.Nodes[k].Type == "property_identifier" && t.Nodes[v].Type == "identifier" {
					a.add(i, Fact{Kind: FactImport, Path: base + "." + t.Text(k), Alias: t.Text(v)})
				}
			}
		}
	}
}

func (a *ta) jsCall(i int32) {
	t := a.t
	fn := t.ChildByField(i, "function")
	if fn < 0 || t.Nodes[fn].Type == "call_expression" {
		return
	}
	path, rooted, ok := a.jsChain(fn)
	if !ok || path == "require" && !rooted {
		return
	}
	a.add(i, Fact{Kind: FactCall, Path: path, Args: a.jsArgs(t.ChildByField(i, "arguments")),
		Receiver: jsReceiver(path, rooted), AssignTo: a.jsAssignTarget(i)})
}

// jsReceiver is the plain local variable a one-dot chain is called on.
func jsReceiver(path string, rooted bool) string {
	if rooted || strings.Count(path, ".") != 1 || notReceiver[firstOf(path)] {
		return ""
	}
	return firstOf(path)
}

func (a *ta) jsNew(i int32) {
	t := a.t
	c := t.ChildByField(i, "constructor")
	if c < 0 {
		return
	}
	path, _, ok := a.jsChain(c)
	if !ok {
		return
	}
	a.add(i, Fact{Kind: FactNew, Path: path, Args: a.jsArgs(t.ChildByField(i, "arguments")), AssignTo: a.jsAssignTarget(i)})
}

// jsValue emits a const fact for a dotted value such as CryptoJS.mode.ECB.
func (a *ta) jsValue(i int32) {
	t := a.t
	n := &t.Nodes[i]
	if n.Parent >= 0 {
		p := &t.Nodes[n.Parent]
		if n.Field == "object" && (p.Type == "member_expression" || p.Type == "subscript_expression") ||
			n.Field == "function" && p.Type == "call_expression" || n.Field == "constructor" && p.Type == "new_expression" ||
			n.Field == "left" && (p.Type == "assignment_expression" || p.Type == "augmented_assignment_expression") {
			return
		}
	}
	if c, rooted, ok := a.jsChain(i); ok && !rooted && strings.Contains(c, ".") && !notReceiver[firstOf(c)] {
		a.add(i, Fact{Kind: FactConst, Path: c})
	}
}

func (a *ta) jsAssign(i int32) {
	t := a.t
	l, r := t.ChildByField(i, "left"), t.ChildByField(i, "right")
	if l < 0 || r < 0 || t.Nodes[l].Type != "member_expression" && t.Nodes[l].Type != "subscript_expression" {
		return
	}
	c, _, ok := a.jsChain(l)
	if !ok {
		return
	}
	v := a.jsArg(r, 0)
	a.add(i, Fact{Kind: FactField, Path: c, Value: &v, Args: []Arg{v}})
	if c == "process.env.NODE_TLS_REJECT_UNAUTHORIZED" && falsyArg(v) {
		a.add(i, Fact{Kind: FactCall, Path: SynthNodeTLSOff})
	}
}

// falsyArg is "0", 0 or false, the values that switch a flag off.
func falsyArg(v Arg) bool {
	return v.Kind == KindString && v.Text == "0" || v.Kind == KindInt && v.Text == "0" || v.Kind == KindBool && v.Text == "false"
}

// jsPair emits `{}.key` for an object-literal key whose value is a plain
// literal or name, with the value mirrored into Args[0] so a pattern can use
// bits_arg or literal_arg on it.
func (a *ta) jsPair(i int32) {
	t := a.t
	p := t.Nodes[i].Parent
	if p < 0 || t.Nodes[p].Type != "object" {
		return
	}
	k, val := t.ChildByField(i, "key"), t.ChildByField(i, "value")
	if k < 0 || val < 0 {
		return
	}
	var key string
	switch t.Nodes[k].Type {
	case "property_identifier":
		key = t.Text(k)
	case "string":
		key = a.jsStr(k)
	default:
		return
	}
	v := a.jsArg(val, 0)
	if v.Kind == KindOther || v.Kind == KindLambda {
		return
	}
	a.add(i, Fact{Kind: FactField, Path: "{}." + key, Value: &v, Args: []Arg{v}})
}

func (a *ta) jsArgs(list int32) []Arg {
	if list < 0 || a.t.Nodes[list].Type != "arguments" {
		return nil
	}
	var out []Arg
	for _, c := range a.t.Children(list) {
		if jsNamed(a.t, c) {
			out = append(out, a.jsArg(c, 0))
		}
	}
	return out
}

func (a *ta) jsArg(i int32, depth int) Arg {
	t := a.t
	if depth > 8 {
		return Arg{Kind: KindOther}
	}
	switch n := &t.Nodes[i]; n.Type {
	case "string":
		return Arg{Kind: KindString, Text: a.jsStr(i)}
	case "template_string":
		for _, c := range t.Children(i) {
			if t.Nodes[c].Type == "template_substitution" {
				return Arg{Kind: KindOther}
			}
		}
		return Arg{Kind: KindString, Text: a.jsStr(i)}
	case "number":
		return intArg(strings.ToLower(t.Text(i)))
	case "true", "false":
		return Arg{Kind: KindBool, Text: n.Type}
	case "null":
		return Arg{Kind: KindNull, Text: "null"}
	case "identifier", "member_expression", "subscript_expression":
		if c, rooted, ok := a.jsChain(i); ok && !rooted {
			return a.resolve(Arg{Kind: KindIdent, Text: c}, i)
		}
	case "arrow_function", "function_expression", "function", "generator_function":
		return Arg{Kind: KindLambda}
	case "parenthesized_expression", "as_expression", "non_null_expression", "satisfies_expression", "type_assertion":
		if c := a.jsInner(i); c >= 0 {
			return a.jsArg(c, depth+1)
		}
	case "unary_expression":
		if c := t.ChildByField(i, "argument"); c >= 0 && strings.HasPrefix(t.Text(i), "-") {
			if v := a.jsArg(c, depth+1); v.Kind == KindInt {
				return Arg{Kind: KindInt, Text: "-" + v.Text}
			}
		}
	case "binary_expression":
		l, r := t.ChildByField(i, "left"), t.ChildByField(i, "right")
		if l >= 0 && r >= 0 && strings.TrimSpace(t.Text(t.ChildByField(i, "operator"))) == "+" {
			x, y := a.jsArg(l, depth+1), a.jsArg(r, depth+1)
			if x.Kind == KindString && y.Kind == KindString {
				return Arg{Kind: KindString, Text: x.Text + y.Text}
			}
		}
	case "array":
		count := 0
		for _, c := range t.Children(i) {
			if !jsNamed(t, c) {
				continue
			}
			if a.jsArg(c, depth+1).Kind != KindInt {
				return Arg{Kind: KindOther}
			}
			count++
		}
		if count > 0 {
			return Arg{Kind: KindBytes}
		}
	case "call_expression":
		if fn := t.ChildByField(i, "function"); fn >= 0 {
			if c, rooted, ok := a.jsChain(fn); ok && !rooted && jsBytesFn[c] {
				return a.jsBytes(a.jsArgs(t.ChildByField(i, "arguments")))
			}
		}
	case "new_expression":
		if c := t.ChildByField(i, "constructor"); c >= 0 {
			if p, _, ok := a.jsChain(c); ok && jsBytesNew(p) {
				return a.jsBytes(a.jsArgs(t.ChildByField(i, "arguments")))
			}
		}
	}
	return Arg{Kind: KindOther}
}

func (a *ta) jsBytes(args []Arg) Arg {
	if len(args) > 0 && (args[0].Kind == KindString || args[0].Kind == KindInt || args[0].Kind == KindBytes) {
		return Arg{Kind: KindBytes, Text: args[0].Text}
	}
	return Arg{Kind: KindOther}
}

// jsAssignTarget names the variable, property or key a call result is stored
// in, looking through a chain on the result, parentheses, await and TS casts.
func (a *ta) jsAssignTarget(i int32) string {
	t := a.t
	for steps := 0; steps < 16; steps++ {
		p := t.Nodes[i].Parent
		if p < 0 {
			return ""
		}
		switch pt := t.Nodes[p].Type; {
		case pt == "parenthesized_expression" || pt == "await_expression" || pt == "as_expression" || pt == "non_null_expression" || pt == "satisfies_expression",
			pt == "member_expression" && t.Nodes[i].Field == "object",
			pt == "call_expression" && t.Nodes[i].Field == "function":
			i = p
		case pt == "variable_declarator" && t.Nodes[i].Field == "value":
			if n := t.ChildByField(p, "name"); n >= 0 && t.Nodes[n].Type == "identifier" {
				return t.Text(n)
			}
			return ""
		case pt == "assignment_expression" && t.Nodes[i].Field == "right":
			if l := t.ChildByField(p, "left"); l >= 0 && (t.Nodes[l].Type == "identifier" || t.Nodes[l].Type == "member_expression") {
				return lastSeg(t.Text(l))
			}
			return ""
		case pt == "pair" && t.Nodes[i].Field == "value":
			if k := t.ChildByField(p, "key"); k >= 0 && t.Nodes[k].Type == "property_identifier" {
				return t.Text(k)
			}
			return ""
		case (pt == "public_field_definition" || pt == "field_definition") && t.Nodes[i].Field == "value":
			if k := t.ChildByField(p, "name"); k >= 0 {
				return t.Text(k)
			}
			if k := t.ChildByField(p, "property"); k >= 0 {
				return t.Text(k)
			}
			return ""
		default:
			return ""
		}
	}
	return ""
}
