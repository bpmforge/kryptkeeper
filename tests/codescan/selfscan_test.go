// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/config"
)

// The repository's own scan (W42-16): every accepted finding says why, and
// the config parses. The code-scan workflow runs this before the scan.
func TestSelfScanBaseline(t *testing.T) {
	root := filepath.Join("..", "..")
	bl, err := codescan.ReadBaseline(filepath.Join(root, codescan.BaselineFileName))
	if err != nil {
		t.Fatal(err)
	}
	if len(bl.Fingerprints) == 0 {
		t.Fatal("the repository baseline is missing or empty")
	}
	for _, e := range bl.Fingerprints {
		if strings.TrimSpace(e.Reason) == "" {
			t.Errorf("baseline entry %s %s:%s has no reason", e.RuleID, e.Path, e.Fingerprint)
		}
	}
	b, err := os.ReadFile(filepath.Join(root, ".kryptkeeper-scan.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Paths.Exclude) != 0 {
		t.Errorf("self-scan excludes %v: test fixtures belong under test paths, not excludes", cfg.Paths.Exclude)
	}
}
