// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"kryptkeeper/internal/codescan/config"
	"kryptkeeper/internal/codescan/rules"
	"kryptkeeper/internal/cryptopolicy"
)

func fpsOf(res *Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.Fingerprint)
	}
	return out
}

func TestFingerprintStableWhenCodeMoves(t *testing.T) {
	a := writeTree(t, map[string]string{"a.go": "package a\nfunc f() {\n\tmd5(x)\n}\n"})
	moved := "package a\n" + strings.Repeat("// pad\n", 20) + "\n\nfunc f() {\n\n   md5(x)   \n}\n"
	b := writeTree(t, map[string]string{"a.go": moved})
	ra, rb := scan(t, a, nil), scan(t, b, nil)
	if len(ra.Findings) != 1 || len(rb.Findings) != 1 {
		t.Fatalf("findings: %d %d", len(ra.Findings), len(rb.Findings))
	}
	if ra.Findings[0].Fingerprint != rb.Findings[0].Fingerprint {
		t.Error("moving the block changed its fingerprint")
	}
	if ra.Findings[0].Line == rb.Findings[0].Line {
		t.Error("test setup: the line should differ")
	}
	c := writeTree(t, map[string]string{"a.go": "package a\nfunc g() {\n\tmd5(x)\n}\n"})
	if scan(t, c, nil).Findings[0].Fingerprint == ra.Findings[0].Fingerprint {
		t.Error("renaming the enclosing function must change the fingerprint")
	}
	d := writeTree(t, map[string]string{"b.go": "package a\nfunc f() {\n\tmd5(x)\n}\n"})
	if scan(t, d, nil).Findings[0].Fingerprint == ra.Findings[0].Fingerprint {
		t.Error("a different path must change the fingerprint")
	}
}

func TestFingerprintDuplicatesGetSuffix(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.go": "func f() {\n md5(x)\n md5(x)\n md5(x)\n}\n"})
	fps := fpsOf(scan(t, dir, nil))
	if len(fps) != 3 || strings.Contains(fps[0], ":") || !strings.HasSuffix(fps[1], ":2") || !strings.HasSuffix(fps[2], ":3") {
		t.Errorf("fingerprints: %v", fps)
	}
}

func TestSuppression(t *testing.T) {
	src := strings.Join([]string{
		"package a",
		"func f() {",
		`	md5(a) // kryptkeeper:ignore code.broken_hash reason="cache key"`,
		`	// kryptkeeper:ignore KK9001,code.other reason="legacy"`,
		"	md5(b)",
		`	md5(c) // kryptkeeper:ignore code.broken_hash`,
		`	md5(d) // kryptkeeper:ignore code.weak_kdf reason="wrong code"`,
		`	md5(e) // kryptkeeper:ignore code.broken_hash reason="   "`,
		"}",
	}, "\n")
	res := scan(t, writeTree(t, map[string]string{"a.go": src}), nil)
	byLine := map[int]Finding{}
	for _, f := range res.Findings {
		if f.RuleID == "KK9001" {
			byLine[f.Line] = f
		}
	}
	if s := byLine[3].Suppression; s == nil || s.Kind != "inSource" || s.Reason != "cache key" {
		t.Errorf("same-line: %+v", s)
	}
	if s := byLine[5].Suppression; s == nil || s.Reason != "legacy" {
		t.Errorf("line-above: %+v", s)
	}
	for _, l := range []int{6, 7, 8} {
		if byLine[l].Suppression != nil {
			t.Errorf("line %d must not be suppressed", l)
		}
	}
	kk0 := map[int]bool{}
	for _, f := range res.Findings {
		if f.RuleID == "KK0000" {
			kk0[f.Line] = true
			if f.Suppression != nil {
				t.Error("KK0000 must not be suppressible")
			}
		}
	}
	if !kk0[6] || !kk0[8] || len(kk0) != 2 {
		t.Errorf("KK0000 lines: %v", kk0)
	}
	if res.Summary.Suppressed != 2 {
		t.Errorf("suppressed count %d", res.Summary.Suppressed)
	}
}

func TestMarkerNeedsCommentIntroducer(t *testing.T) {
	if len(parseMarkers([]byte(`x := "kryptkeeper:ignore code.a reason=\"r\""`))) != 0 {
		t.Error("a string literal is not a comment")
	}
	for _, c := range []string{"// ", "# ", "/* ", "-- ", "; ", "' "} {
		if len(parseMarkers([]byte(c+`kryptkeeper:ignore code.a reason="r"`))) != 1 {
			t.Errorf("marker %q not recognised", c)
		}
	}
	for _, prose := range []string{"// marker is one `kryptkeeper:ignore` comment.", "# see kryptkeeper:ignore's syntax",
		"Use createHash('sha256'); the call should carry a kryptkeeper:ignore with a reason.",
		"// add a kryptkeeper:ignore and a reason"} {
		if len(parseMarkers([]byte(prose))) != 0 {
			t.Errorf("prose quoting the marker is not a suppression: %q", prose)
		}
	}
	for _, ids := range []string{"KK0101", "code.broken_hash,KK0102", "code.dependency_deprecated"} {
		if m := parseMarkers([]byte("// kryptkeeper:ignore " + ids + ` reason="r"`)); len(m) != 1 || m[0].Reason != "r" {
			t.Errorf("ids %q: %+v", ids, m)
		}
	}
	if m := parseMarkers([]byte("// kryptkeeper:ignore")); len(m) != 1 || m[0].Reason != "" {
		t.Errorf("a bare marker is still a marker (and raises KK0000): %+v", m)
	}
}

func TestSeverityOverrideAndDisable(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.go": hitFile + "func g() {\n rsa(k)\n}\n"})
	cfg := config.Default()
	cfg.Rules.Severity = map[string]string{"code.broken_hash": "low"}
	cfg.Rules.Disable = []string{"KK9002"}
	res := scan(t, dir, func(o *Options) { o.Config = cfg })
	if len(res.Findings) != 1 {
		t.Fatalf("findings: %+v", res.Findings)
	}
	f := res.Findings[0]
	if f.Severity != "low" || f.SeverityOverridden != "high" {
		t.Errorf("override: %+v", f)
	}
	if len(res.Usages) == 0 || res.Usages[0].Path != "a.go" {
		t.Errorf("usages: %+v", res.Usages)
	}
}

func TestBaselineRoundTripAndExit(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.go": hitFile})
	opts := func(m func(*Options)) Options {
		o := Options{Root: dir, Rules: testRuleSet(t), Detectors: []Detector{fakeDetector{}}}
		if m != nil {
			m(&o)
		}
		return o
	}
	run := func(o Options) (*Result, int) {
		res, err := Run(context.Background(), o)
		if err != nil {
			t.Fatal(err)
		}
		return res, ExitCode(res, o)
	}
	if _, code := run(opts(nil)); code != ExitFindings {
		t.Errorf("new high finding: exit %d", code)
	}
	if res, code := run(opts(func(o *Options) { o.UpdateBaseline = true })); code != ExitOK || res.Findings[0].BaselineState != BaselineUnchanged {
		t.Errorf("update-baseline run: exit %d", code)
	}
	bl, err := ReadBaseline(filepath.Join(dir, BaselineFileName))
	if err != nil || len(bl.Fingerprints) != 1 || bl.Fingerprints[0].Path != "a.go" || bl.Fingerprints[0].RuleID != "KK9001" {
		t.Fatalf("baseline: %+v %v", bl, err)
	}
	if bl.RulesetVersion != "2026.12.0" || bl.Version != 1 {
		t.Errorf("baseline header: %+v", bl)
	}
	res, code := run(opts(nil))
	if code != ExitOK || res.Findings[0].BaselineState != BaselineUnchanged || res.Summary.Baselined != 1 || res.Summary.New != 0 {
		t.Errorf("baselined: exit %d %+v", code, res.Summary)
	}
	// A reason written into the baseline survives --update-baseline.
	bl.Fingerprints[0].Reason = "accepted: test fixture"
	if err := WriteBaseline(filepath.Join(dir, BaselineFileName), bl.RulesetVersion, bl.Fingerprints); err != nil {
		t.Fatal(err)
	}
	run(opts(func(o *Options) { o.UpdateBaseline = true }))
	if bl, err = ReadBaseline(filepath.Join(dir, BaselineFileName)); err != nil || bl.Fingerprints[0].Reason != "accepted: test fixture" {
		t.Fatalf("reason lost on update: %+v %v", bl, err)
	}
	// A new finding next to a baselined one still fails the run.
	if err := os.WriteFile(filepath.Join(dir, "b.go"), []byte(hitFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, code := run(opts(nil)); code != ExitFindings {
		t.Errorf("new finding beside baseline: exit %d", code)
	}
}

func TestExitCodes(t *testing.T) {
	f := func(code, sev, state string) Finding {
		return Finding{Code: code, Severity: sev, BaselineState: state}
	}
	cases := []struct {
		name string
		res  *Result
		opts Options
		want int
	}{
		{"nil result", nil, Options{}, ExitError},
		{"clean", &Result{}, Options{}, ExitOK},
		{"high new", &Result{Findings: []Finding{f("code.x", "high", BaselineNew)}}, Options{}, ExitFindings},
		{"medium under default", &Result{Findings: []Finding{f("code.x", "medium", BaselineNew)}}, Options{}, ExitOK},
		{"medium with fail-on medium", &Result{Findings: []Finding{f("code.x", "medium", BaselineNew)}}, Options{FailOn: "medium"}, ExitFindings},
		{"fail-on none", &Result{Findings: []Finding{f("code.x", "critical", BaselineNew)}}, Options{FailOn: "none"}, ExitOK},
		{"baselined", &Result{Findings: []Finding{f("code.x", "critical", BaselineUnchanged)}}, Options{}, ExitOK},
		{"suppressed", &Result{Findings: []Finding{{Code: "c", Severity: "high", BaselineState: BaselineNew, Suppression: &Suppression{}}}}, Options{}, ExitOK},
		{"quantum never fails", &Result{Findings: []Finding{f("code.quantum_vulnerable", "critical", BaselineNew)}}, Options{FailOn: "info"}, ExitOK},
		{"partial", &Result{Summary: Summary{Partial: true}}, Options{}, ExitError},
		{"partial allowed clean", &Result{Summary: Summary{Partial: true}}, Options{AllowPartial: true}, ExitOK},
		{"partial allowed findings", &Result{Summary: Summary{Partial: true}, Findings: []Finding{f("code.x", "high", BaselineNew)}}, Options{AllowPartial: true}, ExitFindings},
		{"config fail_on", &Result{Findings: []Finding{f("code.x", "low", BaselineNew)}}, Options{Config: &config.Config{FailOn: "low"}}, ExitFindings},
		{"bad threshold", &Result{}, Options{FailOn: "bogus"}, ExitError},
	}
	for _, c := range cases {
		if got := ExitCode(c.res, c.opts); got != c.want {
			t.Errorf("%s: exit %d, want %d", c.name, got, c.want)
		}
	}
}

func TestPartialScanExit(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.go": "package a\n"})
	o := Options{Root: dir, Rules: testRuleSet(t), Detectors: []Detector{fakeDetector{panic: true}}}
	res, err := Run(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	if ExitCode(res, o) != ExitError {
		t.Error("partial must exit 2")
	}
	o.AllowPartial = true
	if ExitCode(res, o) != ExitOK {
		t.Error("partial with --allow-partial and no findings must exit 0")
	}
}

type denyDialer struct{ calls atomic.Int32 }

func (d *denyDialer) DialContext(context.Context, string, string) (net.Conn, error) {
	d.calls.Add(1)
	return nil, errors.New("network denied")
}

func TestNoNetworkAccess(t *testing.T) {
	d := &denyDialer{}
	oldRes, oldTr := net.DefaultResolver, http.DefaultTransport
	net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, n, a string) (net.Conn, error) {
		return d.DialContext(ctx, n, a)
	}}
	http.DefaultTransport = &http.Transport{DialContext: d.DialContext}
	t.Cleanup(func() { net.DefaultResolver, http.DefaultTransport = oldRes, oldTr })

	dir := writeTree(t, map[string]string{"a.go": hitFile, ".kryptkeeper-scan.yaml": "profile: nist-2030\n"})
	scan(t, dir, func(o *Options) { o.UpdateBaseline = true })
	if n := d.calls.Load(); n != 0 {
		t.Errorf("scanner attempted %d network connections", n)
	}
}

func TestResultCarriesNoSource(t *testing.T) {
	const secret = "SUPERSECRETSTATEMENT"
	dir := writeTree(t, map[string]string{"a.go": "func f() {\n md5(" + secret + ")\n}\n"})
	b, err := json.Marshal(scan(t, dir, nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), secret) {
		t.Error("source text leaked into the result")
	}
}

func FuzzBaseline(f *testing.F) {
	for _, s := range []string{`{"version":1,"fingerprints":[]}`, `{}`, `[`, `{"version":1,"x":1}`, ``} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = ParseBaseline(b) })
}

func FuzzMarkers(f *testing.F) {
	f.Add([]byte(`// kryptkeeper:ignore a,b reason="x"`))
	f.Fuzz(func(t *testing.T, b []byte) { _ = parseMarkers(b) })
}

func TestConditionHolds(t *testing.T) {
	p := cryptopolicy.Default()
	on := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		cond string
		h    Hit
		want bool
	}{
		{"", Hit{}, true},
		{rules.ConditionBelowFloor, Hit{Algorithm: "RSA", KeyBits: 1024}, true},
		{rules.ConditionBelowFloor, Hit{Algorithm: "RSA", KeyBits: 3072}, false},
		{rules.ConditionBelowFloor, Hit{Algorithm: "unknown"}, false},
		{rules.ConditionBelowFloor, Hit{Algorithm: "FROBNICATE"}, false},
		{rules.ConditionQuantumVulnerable, Hit{Algorithm: "ECDSA", Curve: "P-256"}, true},
		{rules.ConditionQuantumVulnerable, Hit{Algorithm: "AES", KeyBits: 256}, false},
	}
	for _, c := range cases {
		if got := conditionHolds(c.cond, c.h, p, on); got != c.want {
			t.Errorf("conditionHolds(%q, %+v) = %v, want %v", c.cond, c.h, got, c.want)
		}
	}
}

type usageOnly struct{}

func (usageOnly) Name() string         { return "usage-only" }
func (usageOnly) Accepts(f *File) bool { return true }
func (usageOnly) Detect(context.Context, *File, *rules.Set) ([]Hit, error) {
	return []Hit{{Line: 3, Usage: &Usage{Kind: "api_call", Algorithm: "unknown"}}}, nil
}

func TestUsageOnlyHit(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := Run(context.Background(), Options{Root: dir, Detectors: []Detector{usageOnly{}}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 0 || len(res.Usages) != 1 || res.Usages[0].Algorithm != "unknown" {
		t.Fatalf("findings %d usages %+v", len(res.Findings), res.Usages)
	}
}
