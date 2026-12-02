// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package golang

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"
)

// maxFoldDepth bounds const-to-const chains so a cycle cannot loop.
const maxFoldDepth = 24

type kind int

const (
	kInt kind = iota + 1
	kString
	kBool
	kBytes
)

// value is a folded compile-time constant. Bytes keep no content: a key is
// never copied out of the source (D-346); only its constness matters.
type value struct {
	k kind
	i int64
	s string
	b bool
}

// text renders the value for comparison with a pattern's equals.
func (v value) text() string {
	switch v.k {
	case kInt:
		return strconv.FormatInt(v.i, 10)
	case kBool:
		return strconv.FormatBool(v.b)
	case kString:
		return v.s
	}
	return ""
}

// knownConsts are stdlib and x/crypto constants whose value a rule needs.
var knownConsts = map[string]int64{
	"crypto/tls.VersionSSL30":                0x0300,
	"crypto/tls.VersionTLS10":                0x0301,
	"crypto/tls.VersionTLS11":                0x0302,
	"crypto/tls.VersionTLS12":                0x0303,
	"crypto/tls.VersionTLS13":                0x0304,
	"golang.org/x/crypto/bcrypt.MinCost":     4,
	"golang.org/x/crypto/bcrypt.DefaultCost": 10,
	"golang.org/x/crypto/bcrypt.MaxCost":     31,
}

type constDef struct {
	expr ast.Expr
	amb  bool
}

// scope maps const names to their declarations: the file's, then the current
// function's. A name declared twice in one scope is ambiguous and never folds.
type scope struct {
	global map[string]constDef
	local  map[string]constDef
}

func collectConsts(into map[string]constDef, root ast.Node, topLevelOnly bool) {
	visit := func(n ast.Node) bool {
		gd, ok := n.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			return true
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, id := range vs.Names {
				if id.Name == "_" {
					continue
				}
				d := constDef{amb: true}
				// A spec with no values repeats the previous one (iota): unresolved.
				if len(vs.Values) == len(vs.Names) {
					d = constDef{expr: vs.Values[i]}
				}
				if _, dup := into[id.Name]; dup {
					d = constDef{amb: true}
				}
				into[id.Name] = d
			}
		}
		return false
	}
	if topLevelOnly {
		if f, ok := root.(*ast.File); ok {
			for _, d := range f.Decls {
				visit(d)
			}
		}
		return
	}
	ast.Inspect(root, visit)
}

func (s *scope) lookup(name string) (constDef, bool) {
	if d, ok := s.local[name]; ok {
		return d, true
	}
	d, ok := s.global[name]
	return d, ok
}

// fileInfo is what resolution needs from one parsed file.
type fileInfo struct {
	imports  map[string]string // local name -> import path
	paths    map[string]bool   // every imported path
	dot      []string          // dot-imported paths
	declared map[string]bool   // top-level names, which shadow dot imports
	sc       scope
}

func importName(p string) string {
	parts := strings.Split(p, "/")
	last := parts[len(parts)-1]
	if len(parts) > 1 && isMajor(last) {
		last = parts[len(parts)-2]
	}
	if i := strings.LastIndex(last, ".v"); i > 0 && isMajor(last[i+1:]) {
		last = last[:i]
	}
	return last
}

func isMajor(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	_, err := strconv.Atoi(s[1:])
	return err == nil
}

func newFileInfo(f *ast.File) *fileInfo {
	fi := &fileInfo{
		imports:  map[string]string{},
		paths:    map[string]bool{},
		declared: map[string]bool{},
		sc:       scope{global: map[string]constDef{}},
	}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || p == "" {
			continue
		}
		fi.paths[p] = true
		switch {
		case imp.Name == nil:
			fi.imports[importName(p)] = p
		case imp.Name.Name == ".":
			fi.dot = append(fi.dot, p)
		case imp.Name.Name != "_":
			fi.imports[imp.Name.Name] = p
		}
	}
	for _, d := range f.Decls {
		switch x := d.(type) {
		case *ast.FuncDecl:
			if x.Recv == nil {
				fi.declared[x.Name.Name] = true
			}
		case *ast.GenDecl:
			for _, sp := range x.Specs {
				switch s := sp.(type) {
				case *ast.ValueSpec:
					for _, n := range s.Names {
						fi.declared[n.Name] = true
					}
				case *ast.TypeSpec:
					fi.declared[s.Name.Name] = true
				}
			}
		}
	}
	collectConsts(fi.sc.global, f, true)
	return fi
}

type qname struct{ path, name string }

// qualify returns the import-path-qualified names an expression can denote:
// pkg.Name through an alias, or Name through each dot import.
func (fi *fileInfo) qualify(e ast.Expr) []qname {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return fi.qualify(x.X)
	case *ast.IndexExpr: // generic instantiation f[T]
		return fi.qualify(x.X)
	case *ast.IndexListExpr:
		return fi.qualify(x.X)
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			if p, ok := fi.imports[id.Name]; ok {
				return []qname{{p, x.Sel.Name}}
			}
		}
	case *ast.Ident:
		if fi.declared[x.Name] {
			return nil
		}
		var out []qname
		for _, p := range fi.dot {
			out = append(out, qname{p, x.Name})
		}
		return out
	}
	return nil
}

// qualified follows const names to the package-qualified constant they alias.
func (fi *fileInfo) qualified(e ast.Expr, depth int) (string, bool) {
	if depth > maxFoldDepth {
		return "", false
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return fi.qualified(x.X, depth+1)
	case *ast.SelectorExpr:
		if id, ok := x.X.(*ast.Ident); ok {
			if p, ok := fi.imports[id.Name]; ok {
				return p + "." + x.Sel.Name, true
			}
		}
	case *ast.Ident:
		if d, ok := fi.sc.lookup(x.Name); ok && !d.amb {
			return fi.qualified(d.expr, depth+1)
		}
	}
	return "", false
}

var intConversions = map[string]bool{
	"int": true, "int8": true, "int16": true, "int32": true, "int64": true,
	"uint": true, "uint8": true, "uint16": true, "uint32": true, "uint64": true,
	"uintptr": true, "byte": true, "rune": true,
}

// eval folds a constant expression. ok is false for anything it cannot prove
// constant, which callers treat as unresolved.
func (fi *fileInfo) eval(e ast.Expr, depth int) (value, bool) {
	if depth > maxFoldDepth || e == nil {
		return value{}, false
	}
	switch x := e.(type) {
	case *ast.ParenExpr:
		return fi.eval(x.X, depth+1)
	case *ast.BasicLit:
		return evalLit(x)
	case *ast.Ident:
		switch x.Name {
		case "true", "false":
			if _, shadow := fi.sc.lookup(x.Name); !shadow {
				return value{k: kBool, b: x.Name == "true"}, true
			}
		}
		if d, ok := fi.sc.lookup(x.Name); ok && !d.amb {
			return fi.eval(d.expr, depth+1)
		}
	case *ast.SelectorExpr:
		if q, ok := fi.qualified(x, depth+1); ok {
			if n, ok := knownConsts[q]; ok {
				return value{k: kInt, i: n}, true
			}
		}
	case *ast.UnaryExpr:
		v, ok := fi.eval(x.X, depth+1)
		switch {
		case !ok:
		case x.Op == token.SUB && v.k == kInt && v.i != -1<<63:
			return value{k: kInt, i: -v.i}, true
		case x.Op == token.ADD && v.k == kInt:
			return v, true
		case x.Op == token.NOT && v.k == kBool:
			return value{k: kBool, b: !v.b}, true
		}
	case *ast.BinaryExpr:
		return fi.evalBinary(x, depth)
	case *ast.CompositeLit:
		return fi.evalBytesLit(x, depth)
	case *ast.SliceExpr:
		if v, ok := fi.eval(x.X, depth+1); ok && v.k == kBytes {
			return v, true
		}
	case *ast.CallExpr:
		return fi.evalConversion(x, depth)
	}
	return value{}, false
}

func evalLit(x *ast.BasicLit) (value, bool) {
	switch x.Kind {
	case token.INT:
		n, err := strconv.ParseInt(x.Value, 0, 64)
		return value{k: kInt, i: n}, err == nil
	case token.STRING:
		s, err := strconv.Unquote(x.Value)
		return value{k: kString, s: s}, err == nil
	case token.CHAR:
		s, err := strconv.Unquote(x.Value)
		for _, r := range s {
			return value{k: kInt, i: int64(r)}, err == nil
		}
	}
	return value{}, false
}

func (fi *fileInfo) evalBinary(x *ast.BinaryExpr, depth int) (value, bool) {
	l, ok := fi.eval(x.X, depth+1)
	if !ok {
		return value{}, false
	}
	r, ok := fi.eval(x.Y, depth+1)
	if !ok {
		return value{}, false
	}
	if l.k == kString && r.k == kString && x.Op == token.ADD {
		return value{k: kString, s: l.s + r.s}, true
	}
	if l.k != kInt || r.k != kInt {
		return value{}, false
	}
	a, b := l.i, r.i
	switch x.Op {
	case token.ADD:
		if s := a + b; (s > a) == (b > 0) {
			return value{k: kInt, i: s}, true
		}
	case token.SUB:
		if s := a - b; (s < a) == (b > 0) {
			return value{k: kInt, i: s}, true
		}
	case token.MUL:
		if a == 0 || b == 0 {
			return value{k: kInt}, true
		}
		if p := a * b; p/b == a && !(a == -1 && b == -1<<63) && !(b == -1 && a == -1<<63) {
			return value{k: kInt, i: p}, true
		}
	case token.SHL:
		if b >= 0 && b < 63 && a >= 0 && (a<<b)>>b == a {
			return value{k: kInt, i: a << b}, true
		}
	case token.SHR:
		if b >= 0 && b < 64 {
			return value{k: kInt, i: a >> b}, true
		}
	case token.OR:
		return value{k: kInt, i: a | b}, true
	case token.AND:
		return value{k: kInt, i: a & b}, true
	}
	return value{}, false
}

// evalBytesLit accepts []byte{...} and [N]byte{...} whose elements all fold.
func (fi *fileInfo) evalBytesLit(x *ast.CompositeLit, depth int) (value, bool) {
	if !isByteSeq(x.Type) {
		return value{}, false
	}
	for _, el := range x.Elts {
		if kv, ok := el.(*ast.KeyValueExpr); ok {
			el = kv.Value
		}
		if v, ok := fi.eval(el, depth+1); !ok || v.k != kInt {
			return value{}, false
		}
	}
	return value{k: kBytes}, true
}

func isByteSeq(t ast.Expr) bool {
	at, ok := t.(*ast.ArrayType)
	if !ok {
		return false
	}
	id, ok := at.Elt.(*ast.Ident)
	return ok && (id.Name == "byte" || id.Name == "uint8")
}

// evalConversion folds []byte("..."), []byte(constString) and int(const).
func (fi *fileInfo) evalConversion(x *ast.CallExpr, depth int) (value, bool) {
	if len(x.Args) != 1 {
		return value{}, false
	}
	switch fn := x.Fun.(type) {
	case *ast.ArrayType:
		if !isByteSeq(fn) {
			return value{}, false
		}
		if v, ok := fi.eval(x.Args[0], depth+1); ok && v.k == kString {
			return value{k: kBytes}, true
		}
	case *ast.Ident:
		if _, shadow := fi.sc.lookup(fn.Name); !shadow && intConversions[fn.Name] {
			if v, ok := fi.eval(x.Args[0], depth+1); ok && v.k == kInt {
				return v, true
			}
		}
		if fn.Name == "string" {
			if v, ok := fi.eval(x.Args[0], depth+1); ok && v.k == kString {
				return v, true
			}
		}
	}
	return value{}, false
}
