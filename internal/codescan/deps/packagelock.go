// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"encoding/json"
	"strings"
)

type lockV1 struct {
	Version      string            `json:"version"`
	Dependencies map[string]lockV1 `json:"dependencies"`
}

type lockPkg struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// parsePackageLock reads lockfile v1 (nested dependencies) and v2/v3
// (packages keyed by node_modules path).
func parsePackageLock(b []byte) ([]Dep, error) {
	var doc struct {
		Packages     map[string]lockPkg `json:"packages"`
		Dependencies map[string]lockV1  `json:"dependencies"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, errMalformed
	}
	var out []Dep
	for k, p := range doc.Packages {
		if k == "" || p.Version == "" {
			continue
		}
		name := p.Name
		if i := strings.LastIndex(k, "node_modules/"); name == "" && i >= 0 {
			name = k[i+len("node_modules/"):]
		}
		if name != "" {
			out = append(out, Dep{Name: name, Version: p.Version, Line: 1})
		}
	}
	out = walkV1(doc.Dependencies, out, 0)
	return sortDeps(dedupe(out)), nil
}

// walkV1 is bounded: json.Unmarshal already limits nesting to 10000, and the
// input is capped, so the depth guard is only a second fence.
func walkV1(m map[string]lockV1, out []Dep, depth int) []Dep {
	if depth > 200 {
		return out
	}
	for n, d := range m {
		if d.Version != "" {
			out = append(out, Dep{Name: n, Version: d.Version, Line: 1})
		}
		out = walkV1(d.Dependencies, out, depth+1)
	}
	return out
}

func dedupe(d []Dep) []Dep {
	seen := map[[2]string]bool{}
	out := d[:0]
	for _, x := range d {
		k := [2]string{x.Name, x.Version}
		if !seen[k] {
			seen[k] = true
			out = append(out, x)
		}
	}
	return out
}
