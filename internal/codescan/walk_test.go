// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"kryptkeeper/internal/codescan/config"
	"kryptkeeper/internal/codescan/rules"
)

const testRules = `ruleset_version: "2026.12.0"
rules:
  - {id: KK0000, code: code.suppression_without_reason, languages: [any], severity: medium, confidence: high, title: t, message: m}
  - {id: KK9001, code: code.broken_hash, languages: [go], severity: high, confidence: high, title: t, message: Weak hash.}
  - {id: KK9002, code: code.quantum_vulnerable, languages: [go], severity: critical, confidence: high, title: t, message: RSA.}
`

func testRuleSet(t testing.TB) *rules.Set {
	t.Helper()
	rs, err := rules.LoadFS(fstest.MapFS{"t.yaml": {Data: []byte(testRules)}})
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

// fakeDetector flags lines containing "md5(" (KK9001) or "rsa(" (KK9002) in
// .go files and names the enclosing func.
type fakeDetector struct {
	sleep time.Duration
	panic bool
}

func (fakeDetector) Name() string         { return "fake" }
func (fakeDetector) Accepts(f *File) bool { return f.Language == "go" }
func (d fakeDetector) Detect(ctx context.Context, f *File, _ *rules.Set) ([]Hit, error) {
	if d.panic {
		panic("boom")
	}
	if d.sleep > 0 {
		select {
		case <-time.After(d.sleep):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	var hits []Hit
	fn := ""
	for i, l := range strings.Split(string(f.Content), "\n") {
		if rest, ok := strings.CutPrefix(l, "func "); ok {
			fn, _, _ = strings.Cut(rest, "(")
		}
		id := ""
		switch {
		case strings.Contains(l, "md5("):
			id = "KK9001"
		case strings.Contains(l, "rsa("):
			id = "KK9002"
		}
		if id != "" {
			hits = append(hits, Hit{RuleID: id, Line: i + 1, Column: 1, Function: fn, Statement: l, Algorithm: "MD5",
				Usage: &Usage{Kind: "api_call", Algorithm: "MD5"}})
		}
	}
	return hits, nil
}

func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func scan(t *testing.T, dir string, mod func(*Options)) *Result {
	t.Helper()
	o := Options{Root: dir, Rules: testRuleSet(t), Detectors: []Detector{fakeDetector{}}}
	if mod != nil {
		mod(&o)
	}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func skippedReason(res *Result, p string) string {
	for _, s := range res.Summary.Skipped {
		if s.Path == p {
			return s.Reason
		}
	}
	return ""
}

func scannedPaths(res *Result) map[string]bool {
	m := map[string]bool{}
	for _, f := range res.Findings {
		m[f.Path] = true
	}
	return m
}

const hitFile = "package a\nfunc f() {\n\tmd5(x)\n}\n"

func TestWalkGitignoreAndExcludes(t *testing.T) {
	dir := writeTree(t, map[string]string{
		".gitignore":            "ignored.go\nbuild/\n",
		"ignored.go":            hitFile,
		"build/x.go":            hitFile,
		"sub/.gitignore":        "inner.go\n!ignored.go\n",
		"sub/inner.go":          hitFile,
		"sub/ignored.go":        hitFile,
		"ok.go":                 hitFile,
		"vendor/v.go":           hitFile,
		".git/hooks/x.go":       hitFile,
		"third_party/deep/t.go": hitFile,
	})
	cfg := config.Default()
	cfg.Paths.Exclude = []string{"vendor/**", "third_party/"}
	res := scan(t, dir, func(o *Options) { o.Config = cfg })
	got := scannedPaths(res)
	for _, want := range []string{"ok.go", "sub/ignored.go"} {
		if !got[want] {
			t.Errorf("%s should be scanned: %v", want, got)
		}
	}
	for _, no := range []string{"ignored.go", "build/x.go", "sub/inner.go", "vendor/v.go", ".git/hooks/x.go", "third_party/deep/t.go"} {
		if got[no] {
			t.Errorf("%s should not be scanned", no)
		}
	}
}

func TestWalkTooLargeAndKeyContainerCap(t *testing.T) {
	dir := writeTree(t, map[string]string{"big.go": hitFile + strings.Repeat("// x\n", 50), "small.go": hitFile, "k.pem": strings.Repeat("A", 100), "k.txt": "x"})
	res := scan(t, dir, func(o *Options) {
		o.MaxFileBytes = 100
		o.MaxKeyContainerBytes = 50
		o.Detectors = []Detector{fakeDetector{}, anyDetector{}}
	})
	if r := skippedReason(res, "big.go"); r != SkipTooLarge {
		t.Errorf("big.go: %q", r)
	}
	if r := skippedReason(res, "k.pem"); r != SkipTooLarge {
		t.Errorf("k.pem: %q (key containers use their own cap)", r)
	}
	if skippedReason(res, "small.go") != "" || skippedReason(res, "k.txt") != "" {
		t.Errorf("unexpected skips: %v", res.Summary.Skipped)
	}
	if res.Summary.Partial {
		t.Error("too_large must not make the scan partial")
	}
	if got := scannedPaths(res); !got["small.go"] {
		t.Error("small.go not scanned")
	}
	// Key containers are measured against the key cap, not the general cap.
	res = scan(t, dir, func(o *Options) {
		o.MaxFileBytes = 1000
		o.MaxKeyContainerBytes = 500
		o.Detectors = []Detector{anyDetector{}}
	})
	if skippedReason(res, "k.pem") != "" {
		t.Error("k.pem under both caps should be read")
	}
}

// anyDetector accepts every file and reports nothing.
type anyDetector struct{}

func (anyDetector) Name() string                                             { return "any" }
func (anyDetector) Accepts(*File) bool                                       { return true }
func (anyDetector) Detect(context.Context, *File, *rules.Set) ([]Hit, error) { return nil, nil }

func TestWalkSymlinks(t *testing.T) {
	outside := writeTree(t, map[string]string{"secret.go": hitFile})
	dir := writeTree(t, map[string]string{"real/a.go": hitFile, "top.go": hitFile})
	mustLink := func(target, name string) {
		t.Helper()
		if err := os.Symlink(target, filepath.Join(dir, name)); err != nil {
			t.Skip("symlinks unavailable:", err)
		}
	}
	mustLink(outside, "escape")                         // absolute, outside
	mustLink("../"+filepath.Base(outside), "relescape") // relative, outside
	mustLink("real", "alias")                           // inside, walked once
	mustLink(".", "cycle")                              // cycle back to the root
	mustLink("top.go", "toplink.go")                    // file inside
	res := scan(t, dir, nil)
	for _, p := range []string{"escape", "relescape"} {
		if r := skippedReason(res, p); r != SkipSymlinkOutside {
			t.Errorf("%s: %q", p, r)
		}
	}
	if !res.Summary.Partial {
		t.Error("an escaping symlink makes the scan partial")
	}
	got := scannedPaths(res)
	if got["escape/secret.go"] || got["relescape/secret.go"] {
		t.Error("read through an escaping symlink")
	}
	if !got["top.go"] {
		t.Errorf("real files missing: %v", got)
	}
	n := 0
	for p := range got {
		if strings.HasSuffix(p, "a.go") {
			n++
		}
	}
	if n != 1 {
		t.Errorf("a directory reached by symlink must be walked once, saw %d copies", n)
	}
}

func TestDeadlineAndPanic(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.go": hitFile})
	res := scan(t, dir, func(o *Options) {
		o.FileDeadline = 20 * time.Millisecond
		o.Detectors = []Detector{fakeDetector{sleep: 5 * time.Second}}
	})
	if r := skippedReason(res, "a.go"); r != SkipDeadline || !res.Summary.Partial {
		t.Errorf("deadline: %q partial=%v", r, res.Summary.Partial)
	}
	res = scan(t, dir, func(o *Options) { o.Detectors = []Detector{fakeDetector{panic: true}} })
	if r := skippedReason(res, "a.go"); r != SkipParseError || !res.Summary.Partial {
		t.Errorf("panic: %q partial=%v", r, res.Summary.Partial)
	}
}

func TestTestPathTagging(t *testing.T) {
	dir := writeTree(t, map[string]string{"x_test.go": hitFile, "testdata/y.go": hitFile, "src/z.go": hitFile})
	res := scan(t, dir, nil)
	for _, f := range res.Findings {
		want := f.Path != "src/z.go"
		if f.Test != want {
			t.Errorf("%s: Test=%v", f.Path, f.Test)
		}
	}
}

func TestContextCancelled(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.go": hitFile})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Run(ctx, Options{Root: dir, Rules: testRuleSet(t), Detectors: []Detector{fakeDetector{}}}); err == nil {
		t.Fatal("expected error")
	}
}

func TestRunErrors(t *testing.T) {
	if _, err := Run(context.Background(), Options{Root: "/nonexistent-codescan-root"}); err == nil {
		t.Error("missing root should error")
	}
	if _, err := Run(context.Background(), Options{Root: t.TempDir(), Profile: "bogus"}); err == nil {
		t.Error("bad profile should error")
	}
	// A detector naming an unknown rule is a bug, not a finding.
	dir := writeTree(t, map[string]string{"a.go": "x"})
	_, err := Run(context.Background(), Options{Root: dir, Rules: testRuleSet(t), Detectors: []Detector{badRule{}}})
	if err == nil {
		t.Error("unknown rule id should error")
	}
}

type badRule struct{}

func (badRule) Name() string       { return "bad" }
func (badRule) Accepts(*File) bool { return true }
func (badRule) Detect(context.Context, *File, *rules.Set) ([]Hit, error) {
	return []Hit{{RuleID: "KK1234", Line: 1}}, nil
}
