// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import "testing"

func TestIgnoreMatching(t *testing.T) {
	type tc struct {
		name  string
		files string // .gitignore body at the root
		path  string
		dir   bool
		want  bool
	}
	cases := []tc{
		{"basename any depth", "*.log", "a/b/x.log", false, true},
		{"basename no match", "*.log", "a/x.txt", false, false},
		{"comment", "# *.log", "x.log", false, false},
		{"negation", "*.log\n!keep.log", "keep.log", false, false},
		{"negation order", "!keep.log\n*.log", "keep.log", false, true},
		{"dir only matches dir", "build/", "build", true, true},
		{"dir only skips file", "build/", "build", false, false},
		{"anchored", "/top.txt", "top.txt", false, true},
		{"anchored not nested", "/top.txt", "a/top.txt", false, false},
		{"slash in middle anchors", "a/b.txt", "a/b.txt", false, true},
		{"slash in middle not nested", "a/b.txt", "x/a/b.txt", false, false},
		{"double star prefix", "**/gen/x.go", "a/b/gen/x.go", false, true},
		{"double star prefix zero", "**/gen/x.go", "gen/x.go", false, true},
		{"double star middle", "a/**/z", "a/b/c/z", false, true},
		{"double star middle zero", "a/**/z", "a/z", false, true},
		{"trailing double star inside", "vendor/**", "vendor/x/y.go", false, true},
		{"trailing double star not self", "vendor/**", "vendor", true, false},
		{"question mark", "f?.go", "fa.go", false, true},
		{"class", "f[0-9].go", "f5.go", false, true},
		{"class no", "f[0-9].go", "fa.go", false, false},
		{"escaped hash", `\#file`, "#file", false, true},
		{"crlf", "*.log\r\n", "a.log", false, true},
		{"bad pattern no panic", "[", "a", false, false},
	}
	for _, c := range cases {
		sets := []ignoreSet{{rules: parseIgnoreFile(c.files)}}
		if got := ignored(sets, c.path, c.dir); got != c.want {
			t.Errorf("%s: ignored(%q, %q) = %v, want %v", c.name, c.files, c.path, got, c.want)
		}
	}
}

func TestNestedIgnoreOverrides(t *testing.T) {
	sets := []ignoreSet{
		{rules: parseIgnoreFile("*.gen")},
		{base: "sub", rules: parseIgnoreFile("!keep.gen")},
	}
	if ignored(sets, "sub/keep.gen", false) {
		t.Error("nested negation should re-include")
	}
	if !ignored(sets, "sub/other.gen", false) {
		t.Error("root rule should still apply")
	}
	if !ignored(sets, "keep.gen", false) {
		t.Error("nested rules must not leak upward")
	}
	// A nested anchored rule is relative to its own directory.
	nested := []ignoreSet{{base: "sub", rules: parseIgnoreFile("/only.txt")}}
	if !ignored(nested, "sub/only.txt", false) || ignored(nested, "only.txt", false) || ignored(nested, "sub/deep/only.txt", false) {
		t.Error("anchoring relative to base is wrong")
	}
}

func FuzzGitignore(f *testing.F) {
	for _, s := range []string{"*.log\n!a", "**/x/**", "a/**/b/**/c", "[", "\\", "/", "!", "# c", "a/", "**"} {
		f.Add(s, "a/b/c.log")
	}
	f.Fuzz(func(t *testing.T, body, p string) {
		_ = ignored([]ignoreSet{{rules: parseIgnoreFile(body)}}, p, false)
		_ = ignored([]ignoreSet{{base: "a", rules: parseIgnoreFile(body)}}, p, true)
	})
}
