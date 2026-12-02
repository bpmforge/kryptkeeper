// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan_test

import (
	"bytes"
	"encoding/json"
	"testing"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
	"kryptkeeper/internal/codescan/sarif"
)

// FuzzSARIFWrite feeds arbitrary result documents (the shape a scan produces
// and the hub upload accepts) to the SARIF writer: it must never panic, and
// whatever it writes must be valid JSON.
func FuzzSARIFWrite(f *testing.F) {
	rs, err := rules.Load()
	if err != nil {
		f.Fatal(err)
	}
	seed, err := json.Marshal(&codescan.Result{
		SchemaVersion: codescan.SchemaVersion, ScannerVersion: "fuzz", RulesetVersion: "x", Profile: "nist-2030",
		Findings: []codescan.Finding{
			{RuleID: "KK0101", Code: "code.broken_hash", Severity: "medium", Confidence: "high", Path: "a/b c.go", Line: 3, Column: 1, Message: "m", Fingerprint: "f"},
			{RuleID: "KK0301", Code: "code.private_key_committed", Severity: "high", Confidence: "high", Path: "k.pem", Line: 0, Message: "m", Fix: &codescan.Fix{Description: "d"}},
		},
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed, "/src")
	f.Add([]byte(`{"findings":[{"rule_id":"KK0000","severity":"bogus","path":"\u0000..//x","line":-5}]}`), "")
	f.Add([]byte(`{}`), "")
	f.Add([]byte(`null`), "/")
	f.Fuzz(func(t *testing.T, doc []byte, srcRoot string) {
		var res codescan.Result
		if json.Unmarshal(doc, &res) != nil {
			return
		}
		var buf bytes.Buffer
		if err := sarif.Write(&buf, &res, rs, sarif.Options{SrcRoot: srcRoot}); err != nil {
			return
		}
		if !json.Valid(buf.Bytes()) {
			t.Fatal("SARIF writer produced invalid JSON")
		}
	})
}
