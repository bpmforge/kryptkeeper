// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sort"
)

// BaselineFileName is the default baseline at the scan root.
const BaselineFileName = ".kryptkeeper-scan-baseline.json"

// BaselineEntry is one accepted finding.
type BaselineEntry struct {
	Fingerprint string `json:"fingerprint"`
	RuleID      string `json:"rule_id"`
	Path        string `json:"path"`
	// Reason says why the finding was accepted. The scanner never writes
	// one; it keeps the reason a person wrote when the baseline is rewritten.
	Reason string `json:"reason,omitempty"`
}

// Baseline is the set of findings a repository has already accepted.
type Baseline struct {
	Version        int             `json:"version"`
	RulesetVersion string          `json:"ruleset_version"`
	Fingerprints   []BaselineEntry `json:"fingerprints"`
}

// ParseBaseline decodes a baseline, rejecting unknown keys and versions.
func ParseBaseline(b []byte) (*Baseline, error) {
	var bl Baseline
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bl); err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	if bl.Version != 1 {
		return nil, fmt.Errorf("baseline: unsupported version %d", bl.Version)
	}
	return &bl, nil
}

// ReadBaseline loads a baseline file. A missing file is an empty baseline.
func ReadBaseline(path string) (*Baseline, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return &Baseline{Version: 1}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("baseline: %w", err)
	}
	return ParseBaseline(b)
}

// has reports whether the baseline holds the fingerprint.
func (b *Baseline) has(fp string) bool {
	_, ok := b.entry(fp)
	return ok
}

func (b *Baseline) entry(fp string) (BaselineEntry, bool) {
	for _, e := range b.Fingerprints {
		if e.Fingerprint == fp {
			return e, true
		}
	}
	return BaselineEntry{}, false
}

// WriteBaseline writes entries sorted by path then fingerprint, so the file
// diffs cleanly in review.
func WriteBaseline(path, rulesetVersion string, entries []BaselineEntry) error {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Path != entries[j].Path {
			return entries[i].Path < entries[j].Path
		}
		return entries[i].Fingerprint < entries[j].Fingerprint
	})
	if entries == nil {
		entries = []BaselineEntry{}
	}
	b, err := json.MarshalIndent(Baseline{Version: 1, RulesetVersion: rulesetVersion, Fingerprints: entries}, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644) //nolint:gosec // a committed repository file, not a secret
}
