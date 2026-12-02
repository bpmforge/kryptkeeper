// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// allowedImports is the single list W42-01's verdict may extend (one entry).
var allowedImports = []string{
	"kryptkeeper/internal/cryptopolicy",
	"kryptkeeper/internal/cbom",
	"kryptkeeper/internal/codescan",
	"github.com/tetratelabs/wazero",
	"gopkg.in/yaml.v3",
}

// testOnlyImports may appear in _test.go files only; tests do not ship.
var testOnlyImports = []string{"github.com/santhosh-tekuri/jsonschema/v6"}

func importAllowed(p string) bool {
	return importAllowedIn(p, false)
}

func importAllowedIn(p string, isTest bool) bool {
	// The module path has no dot either, so name it before the stdlib test.
	if first, _, _ := strings.Cut(p, "/"); first != "kryptkeeper" && !strings.Contains(first, ".") {
		return true // standard library
	}
	if isTest {
		for _, a := range testOnlyImports {
			if p == a {
				return true
			}
		}
	}
	for _, a := range allowedImports {
		if p == a || strings.HasPrefix(p, a+"/") {
			return true
		}
	}
	return false
}

func TestImportsAllowlist(t *testing.T) {
	fset := token.NewFileSet()
	n := 0
	err := filepath.WalkDir(".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") {
			return err
		}
		n++
		f, err := parser.ParseFile(fset, p, nil, parser.ImportsOnly)
		if err != nil {
			return err
		}
		for _, im := range f.Imports {
			ip, _ := strconv.Unquote(im.Path.Value)
			if !importAllowedIn(ip, strings.HasSuffix(p, "_test.go")) {
				t.Errorf("%s imports %q, which the scanner may not depend on", p, ip)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if n == 0 {
		t.Fatal("no go files seen")
	}
}

func TestImportAllowedRejectsHub(t *testing.T) {
	for _, p := range []string{"kryptkeeper/internal/db", "kryptkeeper/internal/bootstrap", "github.com/x/y"} {
		if importAllowed(p) {
			t.Errorf("%s should be rejected", p)
		}
	}
	if importAllowed("github.com/santhosh-tekuri/jsonschema/v6") || !importAllowedIn("github.com/santhosh-tekuri/jsonschema/v6", true) {
		t.Error("jsonschema must be allowed in tests only")
	}
	if !importAllowed("kryptkeeper/internal/codescan/rules") || !importAllowed("os") {
		t.Error("allowed imports rejected")
	}
}
