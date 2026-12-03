// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"context"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"kryptkeeper/internal/codescan/catalogue"
	"kryptkeeper/internal/codescan/syntax"
)

// Bounds on the source read to find a library's calls. The scan engine has its
// own walk and ignore rules; this one is deliberately blunt and small.
const (
	maxSourceFiles = 20000
	maxSourceBytes = 1 << 20
	maxSourceTotal = 256 << 20
)

var skipDirs = map[string]bool{
	"node_modules": true, "vendor": true, "third_party": true, "target": true, "build": true,
	"dist": true, "__pycache__": true, "site-packages": true, "bin": true, "obj": true,
}

var langByExt = map[string]string{
	".go": "go", ".java": "java", ".py": "python", ".js": "javascript", ".mjs": "javascript",
	".cjs": "javascript", ".jsx": "javascript", ".ts": "typescript", ".tsx": "typescript", ".cs": "csharp",
}

// keyWords mark a call into a multi-purpose library as a signature or key
// exchange call. Matching is on the lower-cased name after the library prefix;
// it is a heuristic, which is why the finding stays at info.
var keyWords = []string{
	"sign", "verify", "ecdsa", "ecdh", "ed25519", "ed448", "x25519", "x448", "rsa", "dsa",
	"diffiehellman", "dh", "keyexchange", "key_exchange", "exchange", "agree", "asymmetric",
	"curve25519", "secp", "elliptic", "kem", "encapsulate", "decapsulate",
}

// calledPaths lists the resolved call paths of the source files under dir.
// Read errors skip the file: a dependency finding must never fail on source it
// cannot read, and a missing call only means KK0402 is not raised.
func calledPaths(ctx context.Context, dir string) []string {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil
	}
	defer root.Close()
	var out []string
	seen := map[string]bool{}
	files, total := 0, 0
	werr := fs.WalkDir(root.FS(), ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || ctx.Err() != nil {
			return fs.SkipAll
		}
		name := d.Name()
		if d.IsDir() {
			if p != "." && (skipDirs[name] || strings.HasPrefix(name, ".")) {
				return fs.SkipDir
			}
			return nil
		}
		lang := langByExt[strings.ToLower(path.Ext(name))]
		if lang == "" || !d.Type().IsRegular() {
			return nil
		}
		if files++; files > maxSourceFiles {
			return fs.SkipAll
		}
		b, err := root.ReadFile(filepath.FromSlash(p))
		if err != nil || len(b) > maxSourceBytes {
			return nil
		}
		if total += len(b); total > maxSourceTotal {
			return fs.SkipAll
		}
		var paths []string
		if lang == "go" {
			paths = goCalls(b)
		} else {
			paths = syntax.CallPaths(lang, b)
		}
		for _, c := range paths {
			if !seen[c] {
				seen[c] = true
				out = append(out, c)
			}
		}
		return nil
	})
	if werr != nil {
		return nil
	}
	return out
}

var majorSuffix = regexp.MustCompile(`^v[0-9]+$`)

// goCalls resolves every pkg.Func call through the file's imports.
func goCalls(src []byte) []string {
	f, err := parser.ParseFile(token.NewFileSet(), "", src, parser.SkipObjectResolution)
	if err != nil && f == nil {
		return nil
	}
	names := map[string]string{}
	for _, im := range f.Imports {
		p, err := strconv.Unquote(im.Path.Value)
		if err != nil {
			continue
		}
		alias := goPkgName(p)
		if im.Name != nil {
			alias = im.Name.Name
		}
		if alias != "_" && alias != "." {
			names[alias] = p
		}
	}
	var out []string
	ast.Inspect(f, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		if sel, ok := c.Fun.(*ast.SelectorExpr); ok {
			if id, ok := sel.X.(*ast.Ident); ok {
				if p, ok := names[id.Name]; ok {
					out = append(out, p+"."+sel.Sel.Name)
				}
			}
		}
		return true
	})
	return out
}

// goPkgName guesses the package name from an import path, stepping over a
// /vN major-version suffix.
func goPkgName(p string) string {
	b := path.Base(p)
	if majorSuffix.MatchString(b) && strings.Contains(p, "/") {
		b = path.Base(path.Dir(p))
	}
	return b
}

// callsKeyAPI reports whether any call path lies in one of the library's
// import names and names a signature or key exchange. A library whose purposes
// are only those needs no name check: every call into it is one.
func callsKeyAPI(e *catalogue.Entry, calls []string) bool {
	dedicated := true
	for _, p := range e.Purpose {
		if p != "signature" && p != "key_exchange" {
			dedicated = false
		}
	}
	for _, imp := range e.ImportNames() {
		for _, c := range calls {
			rest, ok := strings.CutPrefix(c, imp)
			if !ok || rest != "" && rest[0] != '.' && rest[0] != '/' {
				continue
			}
			if dedicated {
				return true
			}
			low := strings.ToLower(rest)
			for _, w := range keyWords {
				if strings.Contains(low, w) {
					return true
				}
			}
		}
	}
	return false
}
