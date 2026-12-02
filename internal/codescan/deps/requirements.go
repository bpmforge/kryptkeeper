// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"regexp"
	"strings"
)

var (
	reqName = regexp.MustCompile(`^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(?:\[[^\]]*\])?\s*(.*)$`)
	reqSpec = regexp.MustCompile(`^(===|==|~=|>=|<=|!=|<|>)\s*([A-Za-z0-9][A-Za-z0-9.*+!_-]*)`)
)

// parseRequirements reads a pip requirements file. -r includes and other
// option lines are not followed. The version is the first specifier's.
func parseRequirements(b []byte) ([]Dep, error) {
	var out []Dep
	ls := lines(b)
	for i := 0; i < len(ls); i++ {
		start := i + 1
		l := ls[i]
		for strings.HasSuffix(l, "\\") && i+1 < len(ls) {
			i++
			l = strings.TrimSuffix(l, "\\") + " " + ls[i]
		}
		l = strings.TrimSpace(strings.TrimSuffix(l, "\\"))
		if c := strings.Index(l, " #"); c >= 0 {
			l = l[:c]
		}
		if c := strings.Index(l, ";"); c >= 0 {
			l = l[:c]
		}
		if c := strings.Index(l, " --"); c >= 0 {
			l = l[:c]
		}
		l = strings.TrimSpace(l)
		if l == "" || l[0] == '#' || l[0] == '-' || l[0] == '.' || l[0] == '/' || strings.Contains(l, "://") && !strings.Contains(l, " @ ") {
			continue
		}
		m := reqName.FindStringSubmatch(l)
		if m == nil {
			return nil, errMalformed
		}
		d := Dep{Name: m[1], Line: start}
		if s := reqSpec.FindStringSubmatch(strings.TrimSpace(m[2])); s != nil {
			d.Version = strings.TrimSuffix(s[2], ".*")
		}
		out = append(out, d)
	}
	return sortDeps(out), nil
}
