// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"strings"
	"testing"
	"testing/fstest"
)

const okRule = `  - {id: KK0001, code: code.x, languages: [go], severity: high, confidence: high, title: t, message: m}
`

func fsOf(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for n, c := range files {
		m[n] = &fstest.MapFile{Data: []byte(c)}
	}
	return m
}

func TestEmbeddedLoads(t *testing.T) {
	s, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if s.RulesetVersion == "" {
		t.Error("no ruleset_version")
	}
	r, ok := s.ByID("KK0000")
	if !ok || r.Code != "code.suppression_without_reason" || r.Severity != "medium" || r.Confidence != "high" || !r.AppliesTo("go") {
		t.Errorf("KK0000: %+v", r)
	}
	if r.GuidanceFor("go") == "" {
		t.Error("default guidance should back every language")
	}
}

func TestLoadRejects(t *testing.T) {
	hdr := "ruleset_version: \"1\"\nrules:\n"
	cases := map[string]map[string]string{
		"duplicate id":     {"a.yaml": hdr + okRule + okRule},
		"duplicate across": {"a.yaml": hdr + okRule, "b.yaml": hdr + okRule},
		"unknown key":      {"a.yaml": hdr + "  - {id: KK0001, code: code.x, languages: [go], severity: high, confidence: high, title: t, message: m, bogus: 1}\n"},
		"unknown top key":  {"a.yaml": hdr + okRule + "extra: 1\n"},
		"version mismatch": {"a.yaml": hdr + okRule, "b.yaml": "ruleset_version: \"2\"\nrules: []\n"},
		"missing version":  {"a.yaml": "rules: []\n"},
		"bad severity":     {"a.yaml": hdr + strings.Replace(okRule, "severity: high", "severity: huge", 1)},
		"bad id":           {"a.yaml": hdr + strings.Replace(okRule, "KK0001", "XX1", 1)},
		"bad code":         {"a.yaml": hdr + strings.Replace(okRule, "code.x", "x", 1)},
		"bad confidence":   {"a.yaml": hdr + strings.Replace(okRule, "confidence: high", "confidence: sure", 1)},
		"bad fix":          {"a.yaml": hdr + "  - {id: KK0001, code: code.x, languages: [go], severity: high, confidence: high, title: t, message: m, fix: {kind: rewrite_hash}}\n"},
		"no languages":     {"a.yaml": hdr + strings.Replace(okRule, "[go]", "[]", 1)},
		"no files":         {},
	}
	for name, files := range cases {
		if _, err := LoadFS(fsOf(files)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestLoadAcceptsFixAndPatterns(t *testing.T) {
	s, err := LoadFS(fsOf(map[string]string{"a.yaml": "ruleset_version: \"1\"\nrules:\n  - id: KK0002\n    code: code.tls_old_version\n    languages: [go, java]\n    severity: medium\n    confidence: medium\n    title: t\n    message: m\n    guidance: {go: g, default: d}\n    references: [NIST SP 800-52]\n    fix: {kind: tls_min_version}\n    patterns:\n      - {field: crypto/tls.Config.MinVersion, in: [crypto/tls.VersionTLS10]}\n"}))
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.ByID("KK0002")
	if r.GuidanceFor("go") != "g" || r.GuidanceFor("java") != "d" || r.Fix.Kind != "tls_min_version" || len(r.Patterns) != 1 || r.AppliesTo("python") {
		t.Errorf("rule: %+v", r)
	}
}

func TestSeverityRank(t *testing.T) {
	if SeverityRank("info") != 0 || SeverityRank("critical") != 4 || SeverityRank("x") != -1 {
		t.Error("ranks")
	}
}
