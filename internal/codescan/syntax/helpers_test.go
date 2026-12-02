// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package syntax

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/config"
	"kryptkeeper/internal/codescan/rules"
)

var testEngine *Engine

func TestMain(m *testing.M) {
	e, err := NewEngine(context.Background())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	testEngine = e
	code := m.Run()
	_ = e.Close(context.Background())
	os.Exit(code)
}

var exts = map[string]string{"java": ".java", "python": ".py", "javascript": ".js", "typescript": ".ts", "csharp": ".cs"}

// scanSource runs one file through codescan.Run with the tree-sitter detector.
func scanSource(t *testing.T, lang, src string) *codescan.Result {
	t.Helper()
	return scanWith(t, NewDetector(testEngine, lang), lang, src)
}

func scanWith(t *testing.T, d codescan.Detector, lang, src string) *codescan.Result {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"+exts[lang]), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	res, err := codescan.Run(context.Background(), codescan.Options{
		Root: dir, Config: cfg, Detectors: []codescan.Detector{d}, ScannerVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func treeOf(t *testing.T, lang, src string) *Tree {
	t.Helper()
	tr, err := testEngine.Parse(context.Background(), lang, []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return tr
}

func factsOf(t *testing.T, lang, src string) []Fact {
	t.Helper()
	tr := treeOf(t, lang, src)
	f, err := treeFacts(context.Background(), lang, tr)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func tokenFacts(lang, src string) []Fact {
	return FromTokens(lang, Lex(lang, []byte(src)), []byte(src))
}

func mustRules(t testing.TB) *rules.Set {
	t.Helper()
	rs, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// brief renders findings as "KKnnnn@line" for compact assertions.
func brief(res *codescan.Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, fmt.Sprintf("%s@%d", f.RuleID, f.Line))
	}
	sort.Strings(out)
	return out
}

func has(res *codescan.Result, id string) bool {
	for _, f := range res.Findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func lines(s ...string) string { return strings.Join(s, "\n") + "\n" }
