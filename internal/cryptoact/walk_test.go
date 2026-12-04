// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// walkWriteCalls parses every non-test Go file under root and returns one line
// per call to a method of a WriteClient (a type with an IsWriteClient method)
// made outside an Action implementation (a type with Plan, Execute, Verify and
// Undo methods) and outside the package that declares the client. It matches
// by method name, so it over-reports rather than misses.
func walkWriteCalls(t *testing.T, root string) []string {
	t.Helper()
	fset := token.NewFileSet()
	type file struct {
		path string
		dir  string
		f    *ast.File
	}
	var files []file
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "node_modules" || d.Name() == "vendor" || d.Name() == "testdata") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files = append(files, file{path, filepath.Dir(path), f})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	recvName := func(fd *ast.FuncDecl) string {
		if fd.Recv == nil || len(fd.Recv.List) == 0 {
			return ""
		}
		e := fd.Recv.List[0].Type
		if st, ok := e.(*ast.StarExpr); ok {
			e = st.X
		}
		if id, ok := e.(*ast.Ident); ok {
			return id.Name
		}
		return ""
	}
	methods := map[string]map[string]bool{} // "dir.Type" -> method set
	key := func(dir, typ string) string { return dir + "." + typ }
	for _, f := range files {
		for _, d := range f.f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && recvName(fd) != "" {
				k := key(f.dir, recvName(fd))
				if methods[k] == nil {
					methods[k] = map[string]bool{}
				}
				methods[k][fd.Name.Name] = true
			}
		}
	}
	// Write-client types: where they live and what they can do.
	clientDirs := map[string]string{} // method name -> declaring dir
	for k, set := range methods {
		if !set["IsWriteClient"] {
			continue
		}
		dir := k[:strings.LastIndex(k, ".")]
		for m := range set {
			if m != "IsWriteClient" && ast.IsExported(m) {
				clientDirs[m] = dir
			}
		}
	}
	isAction := func(dir, typ string) bool {
		s := methods[key(dir, typ)]
		return s["Plan"] && s["Execute"] && s["Verify"] && s["Undo"]
	}

	var bad []string
	for _, f := range files {
		for _, d := range f.f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			if r := recvName(fd); r != "" && isAction(f.dir, r) {
				continue
			}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				sel, ok := call.Fun.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if dir, hit := clientDirs[sel.Sel.Name]; hit && dir != f.dir {
					bad = append(bad, fset.Position(call.Pos()).String()+": "+sel.Sel.Name)
				}
				return true
			})
		}
	}
	slices.Sort(bad)
	return bad
}

// TestNoWriteClientCallOutsideAnAction is rule 1: the real tree has no call to
// a write client outside an Action implementation.
func TestNoWriteClientCallOutsideAnAction(t *testing.T) {
	if bad := walkWriteCalls(t, filepath.Join("..", "..", "internal")); len(bad) > 0 {
		t.Fatalf("write client called outside an Action:\n%s", strings.Join(bad, "\n"))
	}
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	root := t.TempDir()
	for name, src := range files {
		p := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

const awsClient = `package awswrite
type Client struct{}
func (Client) IsWriteClient() {}
func (Client) EnableKeyRotation(id string) error { return nil }
`

const awsAction = `package acts
import "x/awswrite"
type EnableRotation struct{ c awswrite.Client }
func (a EnableRotation) Plan() {}
func (a EnableRotation) Verify() {}
func (a EnableRotation) Undo() { a.c.EnableKeyRotation("k") }
func (a EnableRotation) Execute() { a.helper() }
func (a EnableRotation) helper() { a.c.EnableKeyRotation("k") }
`

// TestWalkerFlagsStrayCalls proves the walker works: a call inside an Action
// passes, a call from a handler or a plain function fails.
func TestWalkerFlagsStrayCalls(t *testing.T) {
	clean := writeTree(t, map[string]string{"awswrite/c.go": awsClient, "acts/a.go": awsAction})
	if bad := walkWriteCalls(t, clean); len(bad) != 0 {
		t.Fatalf("flagged a legal tree: %v", bad)
	}
	for name, stray := range map[string]string{
		"function": `package h
import "x/awswrite"
func Handle(c awswrite.Client) { c.EnableKeyRotation("k") }`,
		"method on a non-action": `package h
import "x/awswrite"
type Svc struct{ c awswrite.Client }
func (s Svc) Plan() {}
func (s Svc) Do() { s.c.EnableKeyRotation("k") }`,
		"closure": `package h
import "x/awswrite"
func Later(c awswrite.Client) func() { return func() { c.EnableKeyRotation("k") } }`,
	} {
		root := writeTree(t, map[string]string{"awswrite/c.go": awsClient, "acts/a.go": awsAction, "h/h.go": stray})
		if bad := walkWriteCalls(t, root); len(bad) != 1 || !strings.Contains(bad[0], "h.go") {
			t.Errorf("%s: want exactly one violation in h.go, got %v", name, bad)
		}
	}
}
