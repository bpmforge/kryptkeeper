// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The 1.9 host actions (step-down, rotation, retire) write to a Linux host or
// a Vault through a session, not through a cloud WriteClient, so the tree-walk
// above cannot see them by type. This walk pins the other door: the only calls
// that open a session on a host (Hosts.Privileged, Hosts.Narrow) or dial one for
// rotation (Dialer.Dial) sit inside the executor types listed here. Each of
// those is reached only through an Action's Plan, Execute, Verify or Undo (the
// rotation job through its step tables), and every Action is reached only
// through the approval queue.
func hostSessionOpeners(t *testing.T, root string) []string {
	t.Helper()
	fset := token.NewFileSet()
	var out []string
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
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			recv := ""
			if fd.Recv != nil && len(fd.Recv.List) > 0 {
				e := fd.Recv.List[0].Type
				if st, ok := e.(*ast.StarExpr); ok {
					e = st.X
				}
				if id, ok := e.(*ast.Ident); ok {
					recv = id.Name
				}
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
				inner, ok := sel.X.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if (inner.Sel.Name == "Hosts" && (sel.Sel.Name == "Privileged" || sel.Sel.Name == "Narrow")) ||
					(inner.Sel.Name == "Dialer" && sel.Sel.Name == "Dial") {
					rel, _ := filepath.Rel(root, path)
					out = append(out, filepath.ToSlash(rel)+" "+recv)
				}
				return true
			})
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func TestHostSessionsAreOpenedOnlyByTheExecutors(t *testing.T) {
	got := hostSessionOpeners(t, filepath.Join("..", "..", "internal"))
	want := []string{
		"credrotate/sshkey.go job",
		"stepdown/apply.go Apply",
		"stepdown/verify.go Apply",
	}
	if !slices.Equal(got, want) {
		t.Errorf("host sessions are opened at %v, want %v (a new caller needs a reviewer and a reason)", got, want)
	}
}
