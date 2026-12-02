// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"context"
	"path"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan/config"
	"kryptkeeper/internal/codescan/rules"
)

const goWrapper = "example.com/platform/cryptokit"

// kitDetector stands in for a language detector: a line with "md5(" is a use
// of MD5 (rule KK0101, with a Usage), a line with "homemade(" is a KK0501 hit,
// and a line with "kit.Seal(" is a call through the wrapper. Its package is
// built from the go.mod the walker found, as the Go detector does.
type kitDetector struct {
	hitSeverity string
	panics      bool
	seen        *[]File
}

func (kitDetector) Name() string         { return "kit" }
func (kitDetector) Accepts(f *File) bool { return f.Language == "go" }

func (d kitDetector) Detect(_ context.Context, f *File, _ *rules.Set) ([]Hit, error) {
	if d.seen != nil {
		c := *f
		c.Content = nil
		*d.seen = append(*d.seen, c)
	}
	var hits []Hit
	for i, l := range strings.Split(string(f.Content), "\n") {
		switch {
		case strings.Contains(l, "md5("):
			hits = append(hits, Hit{RuleID: "KK0101", Line: i + 1, Column: 1, Function: "f", Statement: l,
				Algorithm: "MD5", Severity: d.hitSeverity, Usage: &Usage{Kind: "api_call", Algorithm: "MD5"}})
		case strings.Contains(l, "homemade("):
			hits = append(hits, Hit{RuleID: "KK0501", Line: i + 1, Column: 1, Statement: l, Algorithm: "AES"})
		}
	}
	return hits, nil
}

func (d kitDetector) Describe(f *File, wrappers []string) FileInfo {
	if d.panics {
		panic("boom")
	}
	info := FileInfo{Package: f.GoModule}
	if dir := path.Dir(f.Path); f.GoModule != "" && dir != "." {
		info.Package += "/" + strings.TrimPrefix(dir, f.GoModuleDir+"/")
	}
	for i, l := range strings.Split(string(f.Content), "\n") {
		if strings.Contains(l, "kit.Seal(") {
			info.WrapperCalls = append(info.WrapperCalls, WrapperCall{Line: i + 1, Path: wrappers[0] + ".Seal"})
		}
	}
	return info
}

func platformTree() map[string]string {
	return map[string]string{
		"go.mod":             "module example.com/platform\n\ngo 1.22\n",
		"cryptokit/kit.go":   "package cryptokit\nfunc f() {\n\tmd5(x)\n}\n",
		"cmd/direct/main.go": "package main\nfunc f() {\n\tmd5(x)\n}\n",
		"cmd/ok/main.go":     "package main\nfunc f() {\n\tkit.Seal(x)\n}\n",
	}
}

func wrapperRun(t *testing.T, files map[string]string, wrappers []map[string]string, d Detector, mod func(*config.Config)) *Result {
	t.Helper()
	cfg := config.Default()
	cfg.Wrappers = wrappers
	if mod != nil {
		mod(cfg)
	}
	rs, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Options{Root: writeTree(t, files), Config: cfg, Rules: rs, Detectors: []Detector{d}})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func briefFindings(res *Result) []string {
	var out []string
	for _, f := range res.Findings {
		s := f.Path + ":" + f.RuleID
		if f.WrapperCode {
			s += "+wrapper"
		}
		out = append(out, s)
	}
	return out
}

func sameStrings(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("got  %v\nwant %v", got, want)
	}
}

func TestWrapperBypassAndViaWrapper(t *testing.T) {
	res := wrapperRun(t, platformTree(), []map[string]string{{"go": goWrapper}}, kitDetector{}, nil)
	sameStrings(t, briefFindings(res),
		"cmd/direct/main.go:KK0101", "cmd/direct/main.go:KK0503", "cryptokit/kit.go:KK0101+wrapper")
	for _, f := range res.Findings {
		if f.RuleID != "KK0503" {
			continue
		}
		if f.Code != "code.wrapper_bypass" || f.Severity != "medium" || f.Confidence != "high" || f.Line != 3 || f.Algorithm != "MD5" {
			t.Errorf("bypass finding: %+v", f)
		}
		if !strings.Contains(f.Message, goWrapper) {
			t.Errorf("the message must name the wrapper: %q", f.Message)
		}
	}
	var via []Usage
	for _, u := range res.Usages {
		if u.ViaWrapper {
			via = append(via, u)
		}
	}
	if len(via) != 1 || via[0].Path != "cmd/ok/main.go" || via[0].Line != 3 || via[0].Library != goWrapper ||
		via[0].Kind != "api_call" || via[0].Language != "go" {
		t.Errorf("via-wrapper usages: %+v", via)
	}
	// The primitive usages are still inventoried: the original findings stay.
	if len(res.Usages) != 3 {
		t.Errorf("usages: %+v", res.Usages)
	}
}

func TestNoWrapperConfiguredNeverRaisesBypass(t *testing.T) {
	cases := map[string][]map[string]string{
		"none configured":           nil,
		"another language only":     {{"java": "com.example.crypto"}},
		"python and csharp only":    {{"python": "acme.crypto"}, {"csharp": "Acme.Crypto"}},
		"an empty prefix":           {{"go": ""}},
		"a different go prefix too": {{"java": "com.example.crypto"}, {"typescript": "src/crypto"}},
	}
	for name, w := range cases {
		res := wrapperRun(t, platformTree(), w, kitDetector{}, nil)
		for _, f := range res.Findings {
			if f.RuleID == "KK0503" || f.WrapperCode {
				t.Errorf("%s: wrapper behaviour without a Go wrapper: %+v", name, f)
			}
		}
		for _, u := range res.Usages {
			if u.ViaWrapper {
				t.Errorf("%s: via-wrapper usage without a Go wrapper: %+v", name, u)
			}
		}
	}
}

func TestWrapperPrefixIsSegmentAware(t *testing.T) {
	files := platformTree()
	files["cryptokit2/x.go"] = "package cryptokit2\nfunc f() {\n\tmd5(x)\n}\n"
	res := wrapperRun(t, files, []map[string]string{{"go": goWrapper}}, kitDetector{}, nil)
	for _, f := range res.Findings {
		if f.Path == "cryptokit2/x.go" && f.WrapperCode {
			t.Errorf("cryptokit2 is not inside cryptokit: %+v", f)
		}
	}
	got := briefFindings(res)
	if !strings.Contains(strings.Join(got, " "), "cryptokit2/x.go:KK0503") {
		t.Errorf("cryptokit2 should be a bypass: %v", got)
	}
	for _, c := range []struct {
		pkg, prefix string
		want        bool
	}{
		{"a/b", "a/b", true}, {"a/b/c", "a/b", true}, {"a/b.Seal", "a/b", true}, {"a/b2", "a/b", false},
		{"a", "a/b", false}, {"", "a", false}, {"a", "", false}, {"com.example.crypto.Kit", "com.example.crypto", true},
		{"com.example.cryptography", "com.example.crypto", false},
	} {
		if got := WithinPackage(c.pkg, c.prefix); got != c.want {
			t.Errorf("WithinPackage(%q, %q) = %v", c.pkg, c.prefix, got)
		}
	}
}

func TestStrictestSeverityInsideWrapper(t *testing.T) {
	override := func(c *config.Config) { c.Rules.Severity = map[string]string{"code.broken_hash": "info"} }
	w := []map[string]string{{"go": goWrapper}}
	res := wrapperRun(t, platformTree(), w, kitDetector{hitSeverity: "low"}, override)
	for _, f := range res.Findings {
		switch {
		case f.Path == "cryptokit/kit.go":
			// The rule says medium; the detector asked for low (a test-path
			// downgrade) and the config for info. Neither applies here.
			if f.Severity != "medium" || f.SeverityOverridden != "" || !f.WrapperCode {
				t.Errorf("inside the wrapper: %+v", f)
			}
		case f.Path == "cmd/direct/main.go" && f.RuleID == "KK0101":
			if f.Severity != "info" || f.SeverityOverridden != "low" || f.WrapperCode {
				t.Errorf("outside the wrapper the downgrades apply: %+v", f)
			}
		}
	}
	// A config that raises severity does apply inside the wrapper.
	raise := func(c *config.Config) { c.Rules.Severity = map[string]string{"code.broken_hash": "high"} }
	res = wrapperRun(t, platformTree(), w, kitDetector{hitSeverity: "low"}, raise)
	for _, f := range res.Findings {
		if f.Path == "cryptokit/kit.go" && f.Severity != "high" {
			t.Errorf("a raise still applies in the wrapper: %+v", f)
		}
	}
	// A hit that asks for more than the rule says keeps it.
	res = wrapperRun(t, platformTree(), w, kitDetector{hitSeverity: "critical"}, nil)
	for _, f := range res.Findings {
		if f.Path == "cryptokit/kit.go" && f.Severity != "critical" {
			t.Errorf("severity above the rule's must be kept: %+v", f)
		}
	}
}

func TestHomemadeDroppedInsideWrapperOnly(t *testing.T) {
	files := map[string]string{
		"go.mod":           "module example.com/platform\n",
		"cryptokit/kit.go": "package cryptokit\nfunc f() {\n\thomemade(x)\n}\n",
		"app/app.go":       "package app\nfunc f() {\n\thomemade(x)\n}\n",
	}
	res := wrapperRun(t, files, []map[string]string{{"go": goWrapper}}, kitDetector{}, nil)
	sameStrings(t, briefFindings(res), "app/app.go:KK0501")
	// With no wrapper configured the same file is reported.
	res = wrapperRun(t, files, nil, kitDetector{}, nil)
	sameStrings(t, briefFindings(res), "app/app.go:KK0501", "cryptokit/kit.go:KK0501")
}

func TestBypassHonoursSuppressionAndDisable(t *testing.T) {
	files := platformTree()
	files["cmd/direct/main.go"] = "package main\nfunc f() {\n\tmd5(x) // kryptkeeper:ignore code.wrapper_bypass reason=\"legacy shim\"\n}\n"
	w := []map[string]string{{"go": goWrapper}}
	res := wrapperRun(t, files, w, kitDetector{}, nil)
	for _, f := range res.Findings {
		switch {
		case f.RuleID == "KK0503" && f.Suppression == nil, f.RuleID == "KK0101" && f.Path == "cmd/direct/main.go" && f.Suppression != nil:
			t.Errorf("only the bypass is suppressed: %+v", f)
		}
	}
	res = wrapperRun(t, platformTree(), w, kitDetector{}, func(c *config.Config) { c.Rules.Disable = []string{"code.wrapper_bypass"} })
	for _, f := range res.Findings {
		if f.RuleID == "KK0503" {
			t.Errorf("disabled rule raised: %+v", f)
		}
	}
}

func TestBypassFingerprintIsStableAndDistinct(t *testing.T) {
	w := []map[string]string{{"go": goWrapper}}
	a := wrapperRun(t, platformTree(), w, kitDetector{}, nil)
	files := platformTree()
	files["cmd/direct/main.go"] = "package main\n\n\n\nfunc f() {\n\n\tmd5(x)\n}\n"
	b := wrapperRun(t, files, w, kitDetector{}, nil)
	fp := func(res *Result, id string) string {
		for _, f := range res.Findings {
			if f.RuleID == id && f.Path == "cmd/direct/main.go" {
				return f.Fingerprint
			}
		}
		return ""
	}
	if fp(a, "KK0503") == "" || fp(a, "KK0503") != fp(b, "KK0503") {
		t.Errorf("moving the call changed the bypass fingerprint: %q %q", fp(a, "KK0503"), fp(b, "KK0503"))
	}
	if fp(a, "KK0503") == fp(a, "KK0101") {
		t.Error("the bypass and the original finding must not share a fingerprint")
	}
}

func TestDescriberPanicIsContained(t *testing.T) {
	res := wrapperRun(t, platformTree(), []map[string]string{{"go": goWrapper}}, kitDetector{panics: true}, nil)
	// A detector that cannot describe a file leaves it outside any wrapper.
	if len(res.Findings) != 4 {
		t.Errorf("findings: %v", briefFindings(res))
	}
}

func TestWalkerFindsClosestGoMod(t *testing.T) {
	var seen []File
	files := map[string]string{
		"go.mod":         "// comment\nmodule   example.com/root // trailing\n",
		"a.go":           "package a\n",
		"pkg/b.go":       "package b\n",
		"sub/go.mod":     "module \"example.com/sub\"\n",
		"sub/c.go":       "package c\n",
		"sub/deep/d.go":  "package d\n",
		"sub/deep/x.txt": "ignored",
		"bad/go.mod":     "go 1.22\n",
		"bad/e.go":       "package e\n",
	}
	wrapperRun(t, files, nil, kitDetector{seen: &seen}, nil)
	got := map[string]string{}
	for _, f := range seen {
		got[f.Path] = f.GoModule + "@" + f.GoModuleDir
	}
	want := map[string]string{
		"a.go": "example.com/root@.", "pkg/b.go": "example.com/root@.", "sub/c.go": "example.com/sub@sub",
		"sub/deep/d.go": "example.com/sub@sub", "bad/e.go": "example.com/root@.",
	}
	for p, w := range want {
		if got[p] != w {
			t.Errorf("%s: %q, want %q", p, got[p], w)
		}
	}
	seen = nil
	wrapperRun(t, map[string]string{"a.go": "package a\n"}, nil, kitDetector{seen: &seen}, nil)
	if len(seen) != 1 || seen[0].GoModule != "" {
		t.Errorf("without a go.mod GoModule is empty: %+v", seen)
	}
}

func TestParseModulePath(t *testing.T) {
	for in, want := range map[string]string{
		"module a/b\n":                "a/b",
		"\n// c\nmodule\ta/b // x\n":  "a/b",
		"module \"a/b\"\n":            "a/b",
		"module `a/b`\n":              "a/b",
		"modulex a/b\n":               "",
		"go 1.22\nrequire x v1\n":     "",
		"":                            "",
		"module\n":                    "",
		"require (\n module a/b\n)\n": "a/b",
	} {
		if got := parseModulePath([]byte(in)); got != want {
			t.Errorf("parseModulePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWrapperPrefixesCoverTheJavaScriptFamily(t *testing.T) {
	cfg := config.Default()
	cfg.Wrappers = []map[string]string{{"javascript": "src/crypto"}, {"go": "x"}, {"typescript": "lib/kit"}}
	if got := wrapperPrefixes(cfg, "typescript"); strings.Join(got, ",") != "src/crypto,lib/kit" {
		t.Errorf("typescript: %v", got)
	}
	if got := wrapperPrefixes(cfg, "javascript"); strings.Join(got, ",") != "src/crypto,lib/kit" {
		t.Errorf("javascript: %v", got)
	}
	if got := wrapperPrefixes(cfg, "java"); len(got) != 0 {
		t.Errorf("java must not pick up javascript: %v", got)
	}
}

func TestWrapperComponentsInCBOM(t *testing.T) {
	res := &Result{Usages: []Usage{
		{Kind: "api_call", Path: "b.go", Line: 9, Language: "go", Algorithm: "MD5", Library: "crypto/md5"},
		{Kind: "api_call", Path: "z/x.go", Line: 4, Language: "go", Library: goWrapper, ViaWrapper: true},
		{Kind: "api_call", Path: "a/y.go", Line: 7, Language: "go", Library: goWrapper, ViaWrapper: true},
		{Kind: "api_call", Path: "a/y.go", Line: 7, Language: "go", Library: goWrapper, ViaWrapper: true},
	}}
	doc := BuildCBOM(res, CBOMMeta{Name: "r", Serial: "urn:uuid:00000000-0000-0000-0000-000000000000"})
	var refs []string
	for _, c := range doc.Components {
		refs = append(refs, c.BOMRef)
		if c.BOMRef != "wrapper:"+goWrapper {
			continue
		}
		if len(c.Properties) != 1 || c.Properties[0].Name != "kryptkeeper:via_wrapper" || c.Properties[0].Value != "true" {
			t.Errorf("properties: %+v", c.Properties)
		}
		occ := c.Evidence.Occurrences
		if len(occ) != 2 || occ[0].Location != "a/y.go" || occ[1].Location != "z/x.go" {
			t.Errorf("occurrences (sorted, deduplicated): %+v", occ)
		}
	}
	if strings.Join(refs, ",") != "algorithm:MD5,wrapper:"+goWrapper {
		t.Errorf("components (sorted by bom-ref): %v", refs)
	}
}
