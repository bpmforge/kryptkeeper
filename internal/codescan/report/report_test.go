// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
)

func sample() *codescan.Result {
	f := func(id, code, sev, path string, line int) codescan.Finding {
		return codescan.Finding{RuleID: id, Code: code, Severity: sev, Path: path, Line: line, BaselineState: codescan.BaselineNew}
	}
	fs := []codescan.Finding{
		f("KK0108", "code.key_below_policy", "high", "pkg/x/gen.go", 42),
		f("KK0301", "code.private_key_committed", "critical", "deploy/key.pem", 1),
		f("KK0110", "code.tls_old_version", "medium", "pkg/t.go", 3),
		f("KK0305", "code.quantum_vulnerable", "low", "pkg/q.go", 4),
		f("KK0305", "code.quantum_vulnerable", "low", "pkg/r.go", 4),
	}
	fs[0].Function, fs[0].Algorithm, fs[0].KeyBits = "GenKey", "RSA", 1024
	fs[1].Algorithm, fs[1].KeyBits = "RSA", 2048
	fs[3].BaselineState = codescan.BaselineUnchanged
	fs[4].Suppression = &codescan.Suppression{Kind: "inSource", Reason: "tracked"}
	return &codescan.Result{
		ScannerVersion: "1.4.0", RulesetVersion: "2026.12.0", Profile: "nist-2030", Findings: fs,
		Summary: codescan.Summary{
			FilesScanned: 1234, Baselined: 1, Suppressed: 1,
			Skipped: []codescan.Skipped{{Path: "a", Reason: "too_large"}, {Path: "b", Reason: "too_large"}, {Path: "c", Reason: "deadline"}},
		},
	}
}

func TestWriteText(t *testing.T) {
	var b bytes.Buffer
	if err := WriteText(&b, sample(), TextOptions{ExitCode: codescan.ExitFindings}); err != nil {
		t.Fatal(err)
	}
	want := `kryptkeeper-scan 1.4.0  rules 2026.12.0  profile nist-2030
scanned 1,234 files, skipped 3 (1 deadline, 2 too large), partial: no
new findings: 1 critical, 1 high, 1 medium   baselined: 1   suppressed: 1
CRITICAL KK0301 code.private_key_committed  deploy/key.pem:1  RSA 2048
HIGH     KK0108 code.key_below_policy       pkg/x/gen.go:42 (GenKey)  RSA 1024
MEDIUM   KK0110 code.tls_old_version        pkg/t.go:3
exit 1: new findings at or above the fail threshold
`
	if b.String() != want {
		t.Errorf("got:\n%s\nwant:\n%s", b.String(), want)
	}
}

func TestWriteTextVerboseAndColor(t *testing.T) {
	var b bytes.Buffer
	if err := WriteText(&b, sample(), TextOptions{Verbose: true, Color: true, ExitCode: codescan.ExitError}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, w := range []string{"[baselined]", "[suppressed: tracked]", "\x1b[31;1mCRITICAL", "exit 2"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q in:\n%s", w, out)
		}
	}
	b.Reset()
	_ = WriteText(&b, &codescan.Result{}, TextOptions{})
	if strings.Contains(b.String(), "\x1b") || !strings.Contains(b.String(), "new findings: none") || !strings.Contains(b.String(), "exit 0") {
		t.Errorf("empty result:\n%s", b.String())
	}
}

func TestWriteJSON(t *testing.T) {
	var b bytes.Buffer
	if err := WriteJSON(&b, sample()); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	if !strings.HasSuffix(out, "}\n") || !strings.HasPrefix(out, "{\n  \"schema_version\"") {
		t.Errorf("not indented / newline-terminated:\n%.80s", out)
	}
	if strings.Index(out, `"findings"`) > strings.Index(out, `"summary"`) {
		t.Error("field order is not the struct order")
	}
	var back codescan.Result
	if err := json.Unmarshal(b.Bytes(), &back); err != nil || len(back.Findings) != 5 {
		t.Errorf("round trip: %v", err)
	}
}

// allowedStringFields is the review gate for D-346: a new string field on
// Result fails TestResultHasNoSourceTextFields until someone decides it cannot
// carry repository text. "reason" is the suppression justification, written
// by the developer on purpose; it is not read from code.
var allowedStringFields = map[string]bool{
	"rule_id": true, "code": true, "severity": true, "confidence": true, "path": true, "language": true,
	"function": true, "algorithm": true, "mode": true, "curve": true, "message": true, "fingerprint": true,
	"spki_sha256": true, "baseline_state": true, "severity_overridden": true, "kind": true, "reason": true,
	"library": true, "cert_sha256": true, "not_after": true, "description": true, "insert": true,
	// version and ecosystem (W42-09 dependency usages) are package-manager
	// coordinates read from manifests, short identifiers, not source lines.
	"version": true, "ecosystem": true,
	"scanner_version": true, "ruleset_version": true, "policy_version": true, "profile": true,
}

func TestResultHasNoSourceTextFields(t *testing.T) {
	seen := map[string]bool{}
	var walk func(reflect.Type, string)
	walk = func(ty reflect.Type, from string) {
		switch ty.Kind() {
		case reflect.Pointer, reflect.Slice, reflect.Array:
			walk(ty.Elem(), from)
		case reflect.Map:
			walk(ty.Elem(), from)
		case reflect.Struct:
			for i := 0; i < ty.NumField(); i++ {
				f := ty.Field(i)
				name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
				if name == "" || name == "-" {
					t.Errorf("%s.%s has no json name", ty.Name(), f.Name)
					continue
				}
				if f.Type.Kind() == reflect.String {
					seen[name] = true
					if !allowedStringFields[name] {
						t.Errorf("string field %s.%s (%q) is not on the reviewed allowlist", ty.Name(), f.Name, name)
					}
				}
				walk(f.Type, name)
			}
		}
	}
	walk(reflect.TypeOf(codescan.Result{}), "")
	if !seen["message"] || !seen["reason"] || !seen["insert"] {
		t.Errorf("walk did not reach nested types: %v", seen)
	}
}
