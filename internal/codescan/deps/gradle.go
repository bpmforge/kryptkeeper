// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import "strings"

// parseGradleLock reads `group:artifact:version=configurations` lines.
func parseGradleLock(b []byte) ([]Dep, error) {
	var out []Dep
	for i, raw := range lines(b) {
		l := strings.TrimSpace(raw)
		if l == "" || l[0] == '#' || strings.HasPrefix(l, "empty=") {
			continue
		}
		coord, _, _ := strings.Cut(l, "=")
		p := strings.Split(coord, ":")
		if len(p) != 3 || p[0] == "" || p[1] == "" {
			return nil, errMalformed
		}
		out = append(out, Dep{Name: p[0] + ":" + p[1], Version: p[2], Line: i + 1})
	}
	return sortDeps(dedupe(out)), nil
}
