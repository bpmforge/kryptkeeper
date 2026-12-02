// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package sarif

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/keymaterial"
	"kryptkeeper/internal/codescan/report"
	"kryptkeeper/internal/codescan/rules"
)

func loadRules(t testing.TB) *rules.Set {
	t.Helper()
	rs, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	return rs
}

func render(t testing.TB, res *codescan.Result, rs *rules.Set, o Options) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := Write(&b, res, rs, o); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func validate(t *testing.T, doc []byte) {
	t.Helper()
	if err := validateErr(t, doc); err != nil {
		t.Fatalf("SARIF does not validate: %v", err)
	}
}

func validateErr(t *testing.T, doc []byte) error {
	t.Helper()
	raw, err := os.ReadFile("testdata/sarif-schema-2.1.0.json")
	if err != nil {
		t.Fatal(err)
	}
	sd, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	const loc = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	if err := c.AddResource(loc, sd); err != nil {
		t.Fatal(err)
	}
	sch, err := c.Compile(loc)
	if err != nil {
		t.Fatal(err)
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	return sch.Validate(inst)
}

func TestSchemaRejectsBadDocument(t *testing.T) {
	if validateErr(t, []byte(`{"version":"2.1.0","runs":[{"tool":{"driver":{}},"results":[{"level":"loud"}]}]}`)) == nil {
		t.Fatal("the schema accepted an invalid document")
	}
}

func finding(rs *rules.Set, id, sev, path string, line int) codescan.Finding {
	r, _ := rs.ByID(id)
	return codescan.Finding{
		RuleID: id, Code: r.Code, Severity: sev, Confidence: r.Confidence, Path: path, Line: line, Column: 3,
		Language: "go", Message: r.Message, Fingerprint: fmt.Sprintf("fp-%s-%s-%d", id, path, line),
		BaselineState: codescan.BaselineNew,
	}
}

func fullResult(t testing.TB, rs *rules.Set) *codescan.Result {
	fs := []codescan.Finding{
		finding(rs, "KK0301", "critical", "deploy/key.pem", 1),
		finding(rs, "KK0301", "high", "pkg/a b/gen.go", 42),
		finding(rs, "KK0110", "medium", "pkg/tls.go", 7),
		finding(rs, "KK0305", "low", "pkg/q.go", 9),
		finding(rs, "KK0305", "info", "pkg/q.go", 10),
	}
	fs[0].Algorithm, fs[0].KeyBits, fs[0].SPKISHA256 = "RSA", 2048, strings.Repeat("ab", 32)
	fs[1].Function, fs[1].Curve = "GenKey", "P-256"
	fs[2].Fix = &codescan.Fix{Description: "Raise the minimum TLS version", Insert: "tls.VersionTLS12",
		Region: codescan.Region{StartLine: 7, StartColumn: 14, EndLine: 7, EndColumn: 28}}
	fs[3].BaselineState = codescan.BaselineUnchanged
	fs[4].Suppression = &codescan.Suppression{Kind: "inSource", Reason: "migration tracked in JIRA-1"}
	return &codescan.Result{
		SchemaVersion: codescan.SchemaVersion, ScannerVersion: "1.4.0", RulesetVersion: rs.RulesetVersion,
		PolicyVersion: "2026.1", Profile: "nist-2030", Findings: fs,
	}
}

func TestSchemaValid(t *testing.T) {
	rs := loadRules(t)
	out := render(t, fullResult(t, rs), rs, Options{SrcRoot: "/work/my repo"})
	validate(t, out)
	validate(t, render(t, &codescan.Result{ScannerVersion: "1.4.0"}, rs, Options{}))

	var doc struct {
		Runs []struct {
			OriginalURIBaseIDs map[string]struct{ URI string } `json:"originalUriBaseIds"`
			Tool               struct {
				Driver struct {
					Version, SemanticVersion string
					Rules                    []struct {
						ID                   string
						Help                 struct{ Text, Markdown string }
						DefaultConfiguration struct{ Level string }
						Properties           map[string]any
					}
					Properties map[string]string
				}
			}
			Results []struct {
				RuleID              string
				RuleIndex           int
				Level               string
				PartialFingerprints map[string]string
				BaselineState       string
				Suppressions        []struct{ Kind, Justification string }
				Fixes               []json.RawMessage
				Locations           []struct {
					PhysicalLocation struct {
						ArtifactLocation struct{ URI, URIBaseID string }
					}
				}
				Message struct{ Text string }
			}
		}
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	d := run.Tool.Driver
	if d.Version != "1.4.0" || d.SemanticVersion != "1.4.0" || d.Properties["ruleset_version"] != rs.RulesetVersion || d.Properties["profile"] != "nist-2030" {
		t.Errorf("driver = %+v", d)
	}
	if len(d.Rules) != len(rs.Rules) {
		t.Errorf("%d rules, want every rule (%d)", len(d.Rules), len(rs.Rules))
	}
	for _, r := range d.Rules {
		if r.Help.Text == "" || !strings.Contains(r.Help.Markdown, "###") {
			t.Errorf("%s: help missing: %+v", r.ID, r.Help)
		}
	}
	if got := run.OriginalURIBaseIDs["%SRCROOT%"].URI; got != "file:///work/my%20repo/" {
		t.Errorf("srcroot = %q", got)
	}
	res := run.Results
	if len(res) != 5 {
		t.Fatalf("%d results", len(res))
	}
	if res[0].Message.Text != "A private key is stored in the repository, so it is compromised and must be rotated. (algorithm RSA, 2048 bits)" {
		t.Errorf("message = %q", res[0].Message.Text)
	}
	if res[0].PartialFingerprints["kryptkeeper/v1"] == "" || res[0].BaselineState != "new" || res[3].BaselineState != "unchanged" {
		t.Errorf("fingerprint/baseline wrong")
	}
	if len(res[4].Suppressions) != 1 || res[4].Suppressions[0].Kind != "inSource" || res[4].Suppressions[0].Justification == "" {
		t.Errorf("suppressions = %+v", res[4].Suppressions)
	}
	for i, r := range res {
		if (len(r.Fixes) == 1) != (i == 2) {
			t.Errorf("result %d fixes = %d", i, len(r.Fixes))
		}
		if d.Rules[r.RuleIndex].ID != r.RuleID {
			t.Errorf("result %d ruleIndex points at %s", i, d.Rules[r.RuleIndex].ID)
		}
	}
	if u := res[1].Locations[0].PhysicalLocation.ArtifactLocation; u.URI != "pkg/a%20b/gen.go" || u.URIBaseID != "%SRCROOT%" {
		t.Errorf("location = %+v", u)
	}
	for _, banned := range []string{`"snippet"`, `"contextRegion"`} {
		if bytes.Contains(out, []byte(banned)) {
			t.Errorf("output contains %s", banned)
		}
	}
}

func TestLevelAndSecuritySeverity(t *testing.T) {
	for _, c := range []struct{ sev, level, score string }{
		{"critical", "error", "9.5"}, {"high", "error", "8.0"}, {"medium", "warning", "5.5"},
		{"low", "note", "3.0"}, {"info", "note", ""},
	} {
		if l, s := levelFor(c.sev); l != c.level || s != c.score {
			t.Errorf("%s = %s %q, want %s %q", c.sev, l, s, c.level, c.score)
		}
	}
	rs := loadRules(t)
	var doc struct {
		Runs []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID         string
						Properties map[string]any
					}
				}
			}
		}
	}
	if err := json.Unmarshal(render(t, &codescan.Result{}, rs, Options{}), &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range doc.Runs[0].Tool.Driver.Rules {
		src, _ := rs.ByID(r.ID)
		_, has := r.Properties["security-severity"]
		if has != (src.Severity != "info") {
			t.Errorf("%s (%s): security-severity present = %v", r.ID, src.Severity, has)
		}
		if tags, _ := r.Properties["tags"].([]any); len(tags) < 3 || len(tags) > MaxTagsPerRule {
			t.Errorf("%s: tags = %v", r.ID, tags)
		}
	}
}

// fixDetector offers a Fix on every hit, for a rule with fix: and one without.
type fixDetector struct{}

func (fixDetector) Name() string                { return "fix" }
func (fixDetector) Accepts(*codescan.File) bool { return true }
func (fixDetector) Detect(context.Context, *codescan.File, *rules.Set) ([]codescan.Hit, error) {
	fx := &codescan.Fix{Description: "d", Insert: "tls.VersionTLS12", Region: codescan.Region{StartLine: 1, StartColumn: 1, EndLine: 1, EndColumn: 2}}
	return []codescan.Hit{
		{RuleID: "KK0110", Line: 1, Column: 1, Statement: "a", Fix: fx},
		{RuleID: "KK0301", Line: 2, Column: 1, Statement: "b", Fix: fx},
	}, nil
}

func TestEngineDropsFixWithoutRuleFix(t *testing.T) {
	rs := loadRules(t)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.go"), []byte("package a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := codescan.Run(context.Background(), codescan.Options{Root: dir, Rules: rs, Detectors: []codescan.Detector{fixDetector{}}, ScannerVersion: "t"})
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range res.Findings {
		got[f.RuleID] = f.Fix != nil
	}
	if !got["KK0110"] || got["KK0301"] || len(got) != 2 {
		t.Fatalf("fix kept = %v", got)
	}
	var doc struct {
		Runs []struct {
			Results []struct {
				RuleID string
				Fixes  []any
			}
		}
	}
	if err := json.Unmarshal(render(t, res, rs, Options{}), &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range doc.Runs[0].Results {
		if (len(r.Fixes) > 0) != (r.RuleID == "KK0110") {
			t.Errorf("%s fixes = %d", r.RuleID, len(r.Fixes))
		}
	}
}

func TestLargeTreeStaysWithinLimits(t *testing.T) {
	rs := loadRules(t)
	sevs := []string{"critical", "high", "medium", "low", "info"}
	res := &codescan.Result{ScannerVersion: "1.4.0", RulesetVersion: rs.RulesetVersion, Profile: "nist-2030"}
	crit := 0
	for i := 0; i < 60000; i++ {
		sev := sevs[1+(i*7+i/3)%4]
		if i%50 == 0 {
			sev = "critical"
		}
		if sev == "critical" {
			crit++
		}
		f := finding(rs, "KK0301", sev, fmt.Sprintf("src/d%02d/file%04d.go", i%50, i%3000), i/3000+1)
		f.Fingerprint = fmt.Sprintf("%064x", i)
		f.Algorithm, f.KeyBits = "RSA", 1024
		res.Findings = append(res.Findings, f)
	}
	if crit > MaxResultsPerRun {
		t.Fatalf("test setup: %d criticals exceed the cap", crit)
	}
	out := render(t, res, rs, Options{})
	var doc struct {
		Runs []struct {
			Results []struct {
				Level, RuleID string
				Properties    map[string]any
			}
			Properties map[string]any
		}
	}
	if err := json.Unmarshal(out, &doc); err != nil {
		t.Fatal(err)
	}
	run := doc.Runs[0]
	if len(run.Results) != MaxResultsPerRun || run.Properties["truncated"] != true || run.Properties["results_total"] != float64(60000) {
		t.Fatalf("%d results, props %v", len(run.Results), run.Properties)
	}
	kept := 0
	for _, r := range run.Results {
		if r.Properties["severity"] == "critical" {
			kept++
		}
	}
	if kept != crit {
		t.Errorf("kept %d criticals of %d", kept, crit)
	}
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write(out)
	_ = zw.Close()
	if gz.Len() >= MaxGzipBytes {
		t.Errorf("gzip size %d over limit %d", gz.Len(), MaxGzipBytes)
	}
	validate(t, out)
}

func TestNoKeyBytesInOutputs(t *testing.T) {
	dir := t.TempDir()
	var secrets []string
	put := func(name, typ string, der []byte) {
		secrets = append(secrets, base64.StdEncoding.EncodeToString(der), hex.EncodeToString(der))
		block := pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
		for _, line := range strings.Split(string(block), "\n") {
			if len(line) > 20 && !strings.HasPrefix(line, "-----") {
				secrets = append(secrets, line)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, name), block, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 1024)
	put("rsa.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk))
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(ek)
	put("ec.pem", "EC PRIVATE KEY", der)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	der, _ = x509.MarshalPKCS8PrivateKey(ed)
	put("ed.pem", "PRIVATE KEY", der)

	rs := loadRules(t)
	res, err := codescan.Run(context.Background(), codescan.Options{Root: dir, Rules: rs, Detectors: []codescan.Detector{keymaterial.New()}, ScannerVersion: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) < 3 {
		t.Fatalf("only %d findings", len(res.Findings))
	}
	var js, tx bytes.Buffer
	if err := report.WriteJSON(&js, res); err != nil {
		t.Fatal(err)
	}
	if err := report.WriteText(&tx, res, report.TextOptions{Verbose: true}); err != nil {
		t.Fatal(err)
	}
	outs := map[string][]byte{"sarif": render(t, res, rs, Options{}), "json": js.Bytes(), "text": tx.Bytes()}
	for name, o := range outs {
		for _, s := range secrets {
			if strings.Contains(string(o), s) {
				t.Errorf("%s output contains key material", name)
			}
		}
	}
	validate(t, outs["sarif"])
}

func TestWriteRejectsUnknownRuleAndNil(t *testing.T) {
	rs := loadRules(t)
	bad := &codescan.Result{Findings: []codescan.Finding{{RuleID: "KK9999", Severity: "low"}}}
	if err := Write(&bytes.Buffer{}, bad, rs, Options{}); err == nil {
		t.Error("unknown rule accepted")
	}
	if err := Write(&bytes.Buffer{}, nil, rs, Options{}); err == nil {
		t.Error("nil result accepted")
	}
}

func TestNewOnlyLeavesOutAcceptedFindings(t *testing.T) {
	rs := loadRules(t)
	res := &codescan.Result{Findings: []codescan.Finding{
		{RuleID: "KK0110", Severity: "high", Path: "a.go", Line: 1, BaselineState: codescan.BaselineNew},
		{RuleID: "KK0110", Severity: "high", Path: "b.go", Line: 1, BaselineState: "unchanged"},
		{RuleID: "KK0110", Severity: "high", Path: "c.go", Line: 1, BaselineState: codescan.BaselineNew,
			Suppression: &codescan.Suppression{Reason: "r"}},
	}}
	count := func(o Options) int {
		var doc struct{ Runs []struct{ Results []any } }
		if err := json.Unmarshal(render(t, res, rs, o), &doc); err != nil {
			t.Fatal(err)
		}
		return len(doc.Runs[0].Results)
	}
	if n := count(Options{}); n != 3 {
		t.Errorf("default keeps every finding: %d", n)
	}
	if n := count(Options{NewOnly: true}); n != 1 {
		t.Errorf("new-only keeps the one new, unsuppressed finding: %d", n)
	}
}
