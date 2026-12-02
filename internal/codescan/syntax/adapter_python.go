// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"context"
	"regexp"
	"strings"
)

var pyStmt = map[string]bool{
	"expression_statement": true, "return_statement": true, "import_statement": true, "import_from_statement": true,
	"assert_statement": true, "raise_statement": true, "delete_statement": true, "global_statement": true,
	"if_statement": true, "for_statement": true, "while_statement": true, "with_statement": true,
	"try_statement": true, "function_definition": true, "class_definition": true, "match_statement": true,
}

var pyConstName = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)

func pyLeaf(t string) bool { return t == "identifier" }

// FromPythonTree turns a Python tree into facts, in source order.
func FromPythonTree(ctx context.Context, t *Tree) ([]Fact, error) {
	a := newTA(t)
	a.context = a.pyContext
	a.isScope = func(typ string) bool { return typ == "class_definition" || typ == "function_definition" }
	a.isStmt = func(typ string) bool { return pyStmt[typ] }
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
		n := &t.Nodes[i]
		if n.Type == "assignment" && n.Parent >= 0 && t.Nodes[n.Parent].Type == "expression_statement" {
			a.pyConst(int32(i))
		}
	}
	for i := range t.Nodes {
		if i&0xfff == 0 {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		a.pyNode(int32(i))
	}
	return a.facts, nil
}

// pyConst records a module-level NAME = literal; reassignment is rare and an
// upper-case name is a convention for a constant.
func (a *ta) pyConst(i int32) {
	t := a.t
	stmt := t.Nodes[i].Parent
	if t.Nodes[stmt].Parent < 0 || t.Nodes[t.Nodes[stmt].Parent].Type != "module" {
		return
	}
	l, r := t.ChildByField(i, "left"), t.ChildByField(i, "right")
	if l < 0 || r < 0 || t.Nodes[l].Type != "identifier" || !pyConstName.MatchString(t.Text(l)) {
		return
	}
	if v := a.pyArg(r, 0); v.IsConst() {
		a.setConst(t.Text(l), v, -1)
	}
}

var pyRaises = regexp.MustCompile(`\b(raises|assertRaises\w*)\s*\(`)

// pyContext reads where node i sits: in a dictionary entry, or in the body of
// a `with pytest.raises(...)` / `with self.assertRaises(...)` block.
func (a *ta) pyContext(i int32) uint8 {
	t := a.t
	var c uint8
	if p := t.Nodes[i].Parent; p >= 0 && t.Nodes[p].Type == "pair" && t.Nodes[p].Parent >= 0 && t.Nodes[t.Nodes[p].Parent].Type == "dictionary" {
		c |= CtxTable
	}
	child := i
	for p := t.Nodes[i].Parent; p >= 0; child, p = p, t.Nodes[p].Parent {
		switch t.Nodes[p].Type {
		case "function_definition", "class_definition", "lambda", "module":
			return c
		case "with_statement":
			if t.Nodes[child].Field != "body" {
				continue
			}
			for _, cl := range t.Children(p) {
				if t.Nodes[cl].Type == "with_clause" && pyRaises.MatchString(t.Text(cl)) {
					return c | CtxExpectError
				}
			}
		}
	}
	return c
}

func (a *ta) pyNode(i int32) {
	t := a.t
	switch t.Nodes[i].Type {
	case "import_statement":
		a.pyImport(i)
	case "import_from_statement":
		a.pyImportFrom(i)
	case "call":
		a.pyCall(i)
	case "attribute":
		a.pyAttribute(i)
	case "assignment":
		a.pyAssign(i)
	}
}

func (a *ta) pyChain(i int32) (string, bool) {
	return a.chain(i, pyLeaf, "attribute", "object", "attribute")
}

func (a *ta) pyImport(i int32) {
	t := a.t
	for _, c := range t.Children(i) {
		switch t.Nodes[c].Type {
		case "dotted_name":
			a.add(i, Fact{Kind: FactImport, Path: t.Text(c)})
		case "aliased_import":
			n, al := t.ChildByField(c, "name"), t.ChildByField(c, "alias")
			if n >= 0 && al >= 0 {
				a.add(i, Fact{Kind: FactImport, Path: t.Text(n), Alias: t.Text(al)})
			}
		}
	}
}

func (a *ta) pyImportFrom(i int32) {
	t := a.t
	mod := t.ChildByField(i, "module_name")
	if mod < 0 {
		return
	}
	m := t.Text(mod)
	for _, c := range t.Children(i) {
		switch n := &t.Nodes[c]; {
		case c == mod:
		case n.Type == "wildcard_import":
			a.add(i, Fact{Kind: FactImport, Path: m + ".*"})
		case n.Type == "dotted_name":
			a.add(i, Fact{Kind: FactImport, Path: m + "." + t.Text(c), Alias: lastSeg(t.Text(c))})
		case n.Type == "aliased_import":
			nm, al := t.ChildByField(c, "name"), t.ChildByField(c, "alias")
			if nm >= 0 && al >= 0 {
				a.add(i, Fact{Kind: FactImport, Path: m + "." + t.Text(nm), Alias: t.Text(al)})
			}
		}
	}
}

func (a *ta) pyCall(i int32) {
	t := a.t
	fn := t.ChildByField(i, "function")
	if fn < 0 {
		return
	}
	path, ok := a.pyChain(fn)
	if !ok {
		return
	}
	recv := ""
	if t.Nodes[fn].Type == "attribute" && strings.Count(path, ".") == 1 {
		if recv = firstOf(path); notReceiver[recv] {
			recv = ""
		}
	}
	a.add(i, Fact{Kind: FactCall, Path: path, Args: a.pyArgs(t.ChildByField(i, "arguments")), Receiver: recv, AssignTo: a.pyAssignTarget(i)})
}

func firstOf(s string) string {
	h, _ := firstSeg(s)
	return h
}

// pyAttribute emits a const fact for a dotted value such as ssl.CERT_NONE or
// AES.MODE_ECB.
func (a *ta) pyAttribute(i int32) {
	t := a.t
	n := &t.Nodes[i]
	if n.Parent >= 0 {
		p := &t.Nodes[n.Parent]
		if n.Field == "object" && p.Type == "attribute" || n.Field == "function" && p.Type == "call" ||
			n.Field == "left" && p.Type == "assignment" {
			return
		}
	}
	if c, ok := a.pyChain(i); ok {
		a.add(i, Fact{Kind: FactConst, Path: c})
	}
}

func (a *ta) pyAssign(i int32) {
	t := a.t
	l, r := t.ChildByField(i, "left"), t.ChildByField(i, "right")
	if l < 0 || r < 0 || t.Nodes[l].Type != "attribute" {
		return
	}
	c, ok := a.pyChain(l)
	if !ok {
		return
	}
	v := a.pyArg(r, 0)
	a.add(i, Fact{Kind: FactField, Path: c, Value: &v})
}

func (a *ta) pyArgs(list int32) []Arg {
	if list < 0 || a.t.Nodes[list].Type != "argument_list" {
		return nil
	}
	var out []Arg
	for _, c := range a.t.Children(list) {
		n := &a.t.Nodes[c]
		switch {
		case !n.Named || n.Type == "comment":
		case n.Type == "keyword_argument":
			nm, v := a.t.ChildByField(c, "name"), a.t.ChildByField(c, "value")
			if nm >= 0 && v >= 0 {
				arg := a.pyArg(v, 0)
				arg.Name = a.t.Text(nm)
				out = append(out, arg)
			}
		default:
			out = append(out, a.pyArg(c, 0))
		}
	}
	return out
}

// pyString reads a string or concatenated_string node. ok is false when it
// has an interpolation.
func (a *ta) pyString(i int32) (string, bool) {
	t := a.t
	var parts []int32
	if t.Nodes[i].Type == "concatenated_string" {
		parts = t.Children(i)
	} else {
		parts = []int32{i}
	}
	var b strings.Builder
	for _, s := range parts {
		if t.Nodes[s].Type != "string" {
			return "", false
		}
		raw := false
		for _, c := range t.Children(s) {
			switch t.Nodes[c].Type {
			case "interpolation":
				return "", false
			case "string_start":
				raw = strings.ContainsAny(strings.ToLower(t.Text(c)), "r")
			case "string_content":
				if raw {
					b.WriteString(t.Text(c))
				} else {
					b.WriteString(unescape(t.Text(c)))
				}
			}
		}
	}
	return b.String(), true
}

func (a *ta) pyArg(i int32, depth int) Arg {
	t := a.t
	if depth > 8 {
		return Arg{Kind: KindOther}
	}
	switch n := &t.Nodes[i]; n.Type {
	case "string", "concatenated_string":
		if s, ok := a.pyString(i); ok {
			return Arg{Kind: KindString, Text: s}
		}
	case "integer":
		return intArg(strings.ToLower(t.Text(i)))
	case "true", "false":
		return Arg{Kind: KindBool, Text: t.Text(i)}
	case "none":
		return Arg{Kind: KindNull, Text: "None"}
	case "identifier", "attribute":
		if c, ok := a.pyChain(i); ok {
			return a.resolve(Arg{Kind: KindIdent, Text: c}, i)
		}
	case "lambda":
		return Arg{Kind: KindLambda}
	case "parenthesized_expression":
		if c := firstNamed(t, i); c >= 0 {
			return a.pyArg(c, depth+1)
		}
	case "unary_operator":
		if c := t.ChildByField(i, "argument"); c >= 0 && strings.HasPrefix(t.Text(i), "-") {
			if v := a.pyArg(c, depth+1); v.Kind == KindInt {
				return Arg{Kind: KindInt, Text: "-" + v.Text}
			}
		}
	case "call":
		// bytes.fromhex("..."), bytearray(b"..."), "...".encode(): a constant byte string.
		fn := t.ChildByField(i, "function")
		if fn >= 0 {
			if c, ok := a.pyChain(fn); ok && (c == "bytes.fromhex" || c == "bytearray" || c == "bytes") {
				args := a.pyArgs(t.ChildByField(i, "arguments"))
				if len(args) > 0 && args[0].Kind == KindString {
					return Arg{Kind: KindBytes, Text: args[0].Text}
				}
			}
			if t.Nodes[fn].Type == "attribute" && t.Text(t.ChildByField(fn, "attribute")) == "encode" {
				if o := t.ChildByField(fn, "object"); o >= 0 && t.Nodes[o].Type == "string" {
					if s, ok := a.pyString(o); ok {
						return Arg{Kind: KindBytes, Text: s}
					}
				}
			}
		}
	}
	return Arg{Kind: KindOther}
}

// pyAssignTarget names the variable a call result is stored in, looking
// through a chain on the result and parentheses.
func (a *ta) pyAssignTarget(i int32) string {
	t := a.t
	for steps := 0; steps < 16; steps++ {
		p := t.Nodes[i].Parent
		if p < 0 {
			return ""
		}
		switch pt := t.Nodes[p].Type; {
		case pt == "parenthesized_expression",
			pt == "attribute" && t.Nodes[i].Field == "object",
			pt == "call" && t.Nodes[i].Field == "function":
			i = p
		case pt == "assignment" && t.Nodes[i].Field == "right":
			return lastSeg(t.Text(t.ChildByField(p, "left")))
		case pt == "keyword_argument" && t.Nodes[i].Field == "value":
			return t.Text(t.ChildByField(p, "name"))
		default:
			return ""
		}
	}
	return ""
}
