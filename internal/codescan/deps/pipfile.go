// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"encoding/json"
	"strings"
)

// parsePipfileLock reads the default and develop maps.
func parsePipfileLock(b []byte) ([]Dep, error) {
	var doc struct {
		Default map[string]struct {
			Version string `json:"version"`
		} `json:"default"`
		Develop map[string]struct {
			Version string `json:"version"`
		} `json:"develop"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, errMalformed
	}
	var out []Dep
	for n, p := range doc.Default {
		out = append(out, Dep{Name: n, Version: strings.TrimPrefix(p.Version, "=="), Line: 1})
	}
	for n, p := range doc.Develop {
		out = append(out, Dep{Name: n, Version: strings.TrimPrefix(p.Version, "=="), Line: 1})
	}
	return sortDeps(dedupe(out)), nil
}
