// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import "strings"

// Argument kinds.
const (
	KindString = "string"
	KindInt    = "int"
	KindBool   = "bool"
	KindNull   = "null"
	KindIdent  = "ident"
	KindLambda = "lambda"
	// KindBytes is a constant byte array: an array literal, new byte[n], or
	// "text".getBytes(). It counts as a literal for literal_arg.
	KindBytes = "bytes"
	KindOther = "other"
)

// Fact kinds.
const (
	FactImport = "import"
	FactCall   = "call"
	FactNew    = "new"
	FactField  = "field"
	FactConst  = "const"
	// FactPackage is the Java package or C# namespace a file declares (Path is
	// its dotted name). The matcher ignores it; wrappers use it.
	FactPackage = "package"
)

// Arg is one call argument. Name is the keyword (Python); Text is the literal
// value, or the dotted identifier chain for KindIdent.
type Arg struct {
	Name string
	Kind string
	Text string
	// Ref is the identifier a same-file constant byte array was read through
	// (`final byte[] iv = new byte[16]` used as iv), so the matcher can tell a
	// buffer that was later filled from a random source from a literal one.
	Ref string
}

// IsConst reports whether the argument is a compile-time literal.
func (a Arg) IsConst() bool {
	switch a.Kind {
	case KindString, KindInt, KindBool, KindBytes:
		return true
	}
	return false
}

// Fact is what the matcher sees: the same shape from a tree and from a token
// stream, so every rule is written once.
type Fact struct {
	Kind string
	// Path is the dotted chain as written ("Cipher.getInstance",
	// "hashlib.md5"); for an import, the module path (a trailing .* is a
	// wildcard); for a field, the chain including the field
	// ("ssl_ctx.check_hostname", "{}.rejectUnauthorized" for an object key).
	Path string
	// Alias is the local name an import binds. Empty binds nothing (Python
	// "import a.b" makes "a" usable as written).
	Alias string
	Args  []Arg
	// Value is the right-hand side of a field assignment or object key.
	Value *Arg
	// Receiver is the plain local variable a method is called on.
	Receiver string
	// AssignTo is the identifier the call result is assigned to.
	AssignTo  string
	Line, Col int
	// Function is the enclosing method or function, "" at file scope.
	Function string
	// Stmt is the byte span of the enclosing statement. It feeds the
	// fingerprint and is never output.
	Stmt [2]uint32
	// Outer is 1 + the index of the nearest call or constructor fact whose
	// argument list holds this fact; 0 when there is none. Only the tree
	// adapters fill it.
	Outer int
	// Ctx says where in the code the fact sits; tree adapters only.
	Ctx uint8
}

// Fact contexts.
const (
	// CtxExpectError: the code runs where an exception is expected (a
	// pytest.raises block, an assertThrows lambda), so a weak parameter there
	// is being rejected, not used.
	CtxExpectError uint8 = 1 << iota
	// CtxTable: the fact is a key or value of a dictionary literal, a lookup
	// table that names an algorithm without using it.
	CtxTable
)

// positional returns the arguments passed without a keyword.
func (f *Fact) positional() []Arg {
	for i := range f.Args {
		if f.Args[i].Name != "" {
			var out []Arg
			for _, a := range f.Args {
				if a.Name == "" {
					out = append(out, a)
				}
			}
			return out
		}
	}
	return f.Args
}

// argAt finds an argument by position or, failing that, by keyword.
func (f *Fact) argAt(idx int, name string) (Arg, bool) {
	if p := f.positional(); idx >= 0 && idx < len(p) {
		return p[idx], true
	}
	if name != "" {
		for _, a := range f.Args {
			if a.Name == name {
				return a, true
			}
		}
	}
	return Arg{}, false
}

func lastSeg(s string) string {
	if i := strings.LastIndexByte(s, '.'); i >= 0 {
		return s[i+1:]
	}
	return s
}

func firstSeg(s string) (head, rest string) {
	if i := strings.IndexByte(s, '.'); i >= 0 {
		return s[:i], s[i:]
	}
	return s, ""
}
