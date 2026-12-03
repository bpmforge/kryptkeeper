// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"path"
	"strings"

	"kryptkeeper/internal/codescan"
)

// Describe reports the file's package and imports and the calls that resolve
// under a wrapper prefix. It reads the token facts rather than a parse tree:
// the interface has no context to bound a parse, and import and package
// declarations read the same either way.
func (d *detector) Describe(f *codescan.File, wrappers []string) codescan.FileInfo {
	facts := FromTokens(f.Language, Lex(f.Language, f.Content), f.Content)
	return describeFacts(f.Language, f.Path, facts, wrappers)
}

func describeFacts(lang, file string, facts []Fact, wrappers []string) codescan.FileInfo {
	var info codescan.FileInfo
	switch lang {
	case "java", "csharp":
		for i := range facts {
			if facts[i].Kind == FactPackage {
				info.Package = facts[i].Path
				break
			}
		}
	case "python":
		info.Package = pythonModule(file)
	default:
		info.Package = file
	}
	seen := map[string]bool{}
	for i := range facts {
		if facts[i].Kind != FactImport {
			continue
		}
		p := strings.TrimSuffix(facts[i].Path, ".*")
		if !seen[p] {
			seen[p] = true
			info.Imports = append(info.Imports, p)
		}
	}
	sc := newScope(lang, facts)
	for i := range facts {
		f := &facts[i]
		if f.Kind != FactCall && f.Kind != FactNew {
			continue
		}
		if p, ok := wrapperPath(sc, lang, file, f.Path, wrappers); ok {
			info.WrapperCalls = append(info.WrapperCalls, codescan.WrapperCall{Line: f.Line, Path: p})
		}
	}
	return info
}

// wrapperPath resolves a call chain through the file's imports and reports
// the resolved path when it lies under a wrapper prefix.
func wrapperPath(sc *scope, lang, file, chain string, wrappers []string) (string, bool) {
	for _, q := range sc.candidates(chain) {
		if (lang == "javascript" || lang == "typescript") && strings.HasPrefix(q, ".") {
			q = path.Join(path.Dir(file), q) // a relative specifier names a path in the repository
		}
		for _, w := range wrappers {
			if codescan.WithinPackage(q, w) {
				return q, true
			}
		}
	}
	return "", false
}

// pythonModule is the dotted module a Python file defines, from its path
// relative to the scan root, without a leading src/.
func pythonModule(file string) string {
	m := strings.TrimSuffix(file, ".py")
	m = strings.TrimSuffix(m, "/__init__")
	m = strings.TrimPrefix(m, "src/")
	return strings.ReplaceAll(m, "/", ".")
}

// CallPaths returns the qualified name of every call and constructor in a
// source file, resolved through its imports, without duplicates. The
// dependency scanner uses it to tell whether code calls a library. It reads
// the token facts, so it needs no parser and cannot fail on a broken file.
func CallPaths(lang string, src []byte) []string {
	facts := FromTokens(lang, Lex(lang, src), src)
	sc := newScope(lang, facts)
	seen := map[string]bool{}
	var out []string
	for i := range facts {
		f := &facts[i]
		if f.Kind != FactCall && f.Kind != FactNew {
			continue
		}
		for _, q := range sc.candidates(f.Path) {
			if !seen[q] {
				seen[q] = true
				out = append(out, q)
			}
		}
	}
	return out
}
