// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import "encoding/json"

// parseNugetLock reads dependencies.<framework>.<name>.resolved.
func parseNugetLock(b []byte) ([]Dep, error) {
	var doc struct {
		Dependencies map[string]map[string]struct {
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, errMalformed
	}
	var out []Dep
	for _, fw := range doc.Dependencies {
		for n, p := range fw {
			out = append(out, Dep{Name: n, Version: p.Resolved, Line: 1})
		}
	}
	return sortDeps(dedupe(out)), nil
}
