// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package golang

import (
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
)

func TestDescribePackagePath(t *testing.T) {
	for _, c := range []struct {
		path, mod, modDir, want string
	}{
		{"cryptokit/kit.go", "example.com/platform", ".", "example.com/platform/cryptokit"},
		{"main.go", "example.com/platform", ".", "example.com/platform"},
		{"a/b/c.go", "example.com/platform", "", "example.com/platform/a/b"},
		{"svc/api/x.go", "example.com/svc", "svc", "example.com/svc/api"},
		{"svc/x.go", "example.com/svc", "svc", "example.com/svc"},
		{"svc/api/v2/x.go", "example.com/svc", "svc", "example.com/svc/api/v2"},
		{"a/x.go", "", "", ""},
	} {
		got := New().(codescan.Describer).Describe(&codescan.File{Path: c.path, GoModule: c.mod, GoModuleDir: c.modDir, Content: []byte("package x\n")}, nil).Package
		if got != c.want {
			t.Errorf("%s in %s@%s: %q, want %q", c.path, c.mod, c.modDir, got, c.want)
		}
	}
}

func TestDescribeImportsAndWrapperCalls(t *testing.T) {
	src := strings.Join([]string{
		"package main",
		"import (",
		"\t\"crypto/md5\"",
		"\tck \"example.com/platform/cryptokit\"",
		"\t\"example.com/platform/cryptokit2\"",
		"\t\"example.com/platform/cryptokit/sub\"",
		")",
		"func main() {",
		"\tck.Seal(nil)",
		"\tcryptokit2.Seal(nil)",
		"\tsub.Do()",
		"\tmd5.New()",
		"}",
	}, "\n")
	info := New().(codescan.Describer).Describe(&codescan.File{Path: "cmd/m.go", GoModule: "example.com/platform", GoModuleDir: ".", Content: []byte(src)},
		[]string{"example.com/platform/cryptokit"})
	if got := strings.Join(info.Imports, " "); got != "crypto/md5 example.com/platform/cryptokit example.com/platform/cryptokit/sub example.com/platform/cryptokit2" {
		t.Errorf("imports: %s", got)
	}
	var got []string
	for _, c := range info.WrapperCalls {
		got = append(got, c.Path)
	}
	if strings.Join(got, " ") != "example.com/platform/cryptokit.Seal example.com/platform/cryptokit/sub.Do" ||
		info.WrapperCalls[0].Line != 9 {
		t.Errorf("wrapper calls: %+v", info.WrapperCalls)
	}
	// A file that does not parse still reports its package.
	bad := New().(codescan.Describer).Describe(&codescan.File{Path: "a.go", GoModule: "m", GoModuleDir: ".", Content: []byte("\x00\x01")}, []string{"m"})
	if bad.Package != "m" {
		t.Errorf("unparseable: %+v", bad)
	}
}
