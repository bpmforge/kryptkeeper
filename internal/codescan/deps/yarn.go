// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"bytes"
	"strings"

	"gopkg.in/yaml.v3"
)

// parseYarnLock reads yarn v1 text lockfiles and berry YAML lockfiles.
func parseYarnLock(b []byte) ([]Dep, error) {
	if bytes.Contains(b, []byte("__metadata:")) {
		return parseYarnBerry(b)
	}
	var out []Dep
	cur, curLine, headers := "", 0, 0
	content := false
	for i, l := range lines(b) {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		content = true
		if l[0] != ' ' && l[0] != '\t' {
			if !strings.HasSuffix(t, ":") {
				return nil, errMalformed
			}
			first, _, _ := strings.Cut(strings.TrimSuffix(t, ":"), ",")
			cur, curLine = yarnName(unquote(strings.TrimSpace(first))), i+1
			headers++
			continue
		}
		if v, ok := strings.CutPrefix(t, "version "); ok && cur != "" {
			out = append(out, Dep{Name: cur, Version: unquote(strings.TrimSpace(v)), Line: curLine})
		}
	}
	if content && headers == 0 {
		return nil, errMalformed
	}
	return sortDeps(dedupe(out)), nil
}

// yarnName cuts the range off `name@range`; a scope's @ is not a separator.
func yarnName(spec string) string {
	if len(spec) < 2 {
		return spec
	}
	if i := strings.Index(spec[1:], "@"); i >= 0 {
		return spec[:i+1]
	}
	return spec
}

func parseYarnBerry(b []byte) ([]Dep, error) {
	var doc map[string]struct {
		Version string `yaml:"version"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		return nil, errMalformed
	}
	var out []Dep
	for k, v := range doc {
		if k == "__metadata" || v.Version == "" {
			continue
		}
		first, _, _ := strings.Cut(k, ",")
		out = append(out, Dep{Name: yarnName(unquote(strings.TrimSpace(first))), Version: v.Version, Line: 1})
	}
	return sortDeps(dedupe(out)), nil
}
