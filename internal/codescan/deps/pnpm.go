// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
)

// parsePnpmLock reads the packages: keys of pnpm lockfiles v5 to v9.
func parsePnpmLock(b []byte) ([]Dep, error) {
	var doc struct {
		LockfileVersion any            `yaml:"lockfileVersion"`
		Packages        map[string]any `yaml:"packages"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, errMalformed
	}
	v5 := strings.HasPrefix(fmt.Sprint(doc.LockfileVersion), "5")
	var out []Dep
	for k := range doc.Packages {
		if n, v, ok := pnpmKey(k, v5); ok {
			out = append(out, Dep{Name: n, Version: v, Line: 1})
		}
	}
	return sortDeps(dedupe(out)), nil
}

// pnpmKey splits `/name@1.0.0`, `name@1.0.0(peer@2)`, `/@scope/name@1.0.0`
// and the v5 form `/name/1.0.0_peer`.
func pnpmKey(k string, v5 bool) (name, version string, ok bool) {
	k = strings.TrimPrefix(k, "/")
	if i := strings.Index(k, "("); i >= 0 {
		k = k[:i]
	}
	if v5 {
		i := strings.LastIndex(k, "/")
		if i <= 0 {
			return "", "", false
		}
		name, version = k[:i], k[i+1:]
		if j := strings.Index(version, "_"); j >= 0 {
			version = version[:j]
		}
	} else {
		if len(k) < 2 {
			return "", "", false
		}
		i := strings.LastIndex(k[1:], "@") + 1
		if i <= 0 {
			return "", "", false
		}
		name, version = k[:i], k[i+1:]
	}
	if name == "" || version == "" {
		return "", "", false
	}
	return name, version, true
}
