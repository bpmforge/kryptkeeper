// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"context"
	"errors"
	"testing"

	"kryptkeeper/internal/codescan/rules"
)

// degradingDetector returns its hit together with ErrDegraded, as the syntax
// detector does after a lexer fallback.
type degradingDetector struct{ err error }

func (degradingDetector) Name() string         { return "degrading" }
func (degradingDetector) Accepts(f *File) bool { return f.Language == "go" }
func (d degradingDetector) Detect(_ context.Context, _ *File, _ *rules.Set) ([]Hit, error) {
	return []Hit{{RuleID: "KK9001", Line: 1, Column: 1, Statement: "x", Confidence: "medium"}}, d.err
}

func TestDegradedFileKeepsHitsAndIsNotPartial(t *testing.T) {
	dir := writeTree(t, map[string]string{"b.go": "package b\n", "a.go": "package a\n"})
	res := scan(t, dir, func(o *Options) { o.Detectors = []Detector{degradingDetector{err: ErrDegraded}} })
	if len(res.Findings) != 2 || res.Findings[0].Confidence != "medium" {
		t.Fatalf("findings: %+v", res.Findings)
	}
	if got := res.Summary.Degraded; len(got) != 2 || got[0] != "a.go" || got[1] != "b.go" {
		t.Errorf("degraded: %v", got)
	}
	if res.Summary.Partial || len(res.Summary.Skipped) != 0 {
		t.Errorf("a degraded scan is not partial: %+v", res.Summary)
	}
}

func TestDegradedIsNeverNil(t *testing.T) {
	res := scan(t, writeTree(t, map[string]string{"a.go": "package a\n"}), nil)
	if res.Summary.Degraded == nil || len(res.Summary.Degraded) != 0 {
		t.Errorf("degraded: %#v", res.Summary.Degraded)
	}
}

func TestDetectorErrorStillSkips(t *testing.T) {
	dir := writeTree(t, map[string]string{"a.go": "package a\n"})
	res := scan(t, dir, func(o *Options) { o.Detectors = []Detector{degradingDetector{err: errors.New("bad")}} })
	if !res.Summary.Partial || skippedReason(res, "a.go") != SkipParseError || len(res.Summary.Degraded) != 0 {
		t.Errorf("summary: %+v", res.Summary)
	}
}
