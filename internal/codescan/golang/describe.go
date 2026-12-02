// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package golang

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"sort"
	"strconv"

	"kryptkeeper/internal/codescan"
)

// Describe reports the file's package import path (the module path from the
// closest go.mod plus the directory below it), its imports and the calls that
// go through a wrapper package.
func (detector) Describe(f *codescan.File, wrappers []string) codescan.FileInfo {
	info := codescan.FileInfo{Package: packagePath(f)}
	fset := token.NewFileSet()
	file, _ := parser.ParseFile(fset, f.Path, f.Content, parser.SkipObjectResolution)
	if file == nil {
		return info
	}
	for _, im := range file.Imports {
		if p, err := strconv.Unquote(im.Path.Value); err == nil && p != "" {
			info.Imports = append(info.Imports, p)
		}
	}
	sort.Strings(info.Imports)
	fi := newFileInfo(file)
	ast.Inspect(file, func(n ast.Node) bool {
		c, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		for _, q := range fi.qualify(c.Fun) {
			for _, w := range wrappers {
				if codescan.WithinPackage(q.path, w) {
					info.WrapperCalls = append(info.WrapperCalls, codescan.WrapperCall{
						Line: fset.Position(c.Pos()).Line, Path: q.path + "." + q.name,
					})
					break
				}
			}
		}
		return true
	})
	return info
}

// packagePath is the import path of the file's package, "" without a go.mod.
func packagePath(f *codescan.File) string {
	if f.GoModule == "" {
		return ""
	}
	dir := path.Dir(f.Path)
	if f.GoModuleDir != "" && f.GoModuleDir != "." {
		dir = relDir(dir, f.GoModuleDir)
	}
	if dir == "." || dir == "" {
		return f.GoModule
	}
	return f.GoModule + "/" + dir
}

// relDir returns dir relative to base, both slash paths with base a prefix.
func relDir(dir, base string) string {
	if dir == base {
		return "."
	}
	if len(dir) > len(base) && dir[:len(base)] == base && dir[len(base)] == '/' {
		return dir[len(base)+1:]
	}
	return dir
}
