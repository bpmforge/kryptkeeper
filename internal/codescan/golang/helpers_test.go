// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package golang

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
)

func parseInfo(t *testing.T, src string) *fileInfo {
	t.Helper()
	f, err := parser.ParseFile(token.NewFileSet(), "x.go", src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return newFileInfo(f)
}

func identOf(name string) ast.Expr { return ast.NewIdent(name) }
