// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"strings"
)

// parseGoMod reads require lines and blocks. `// indirect` is only a comment:
// the dependency is kept. replace, exclude and retract are ignored.
func parseGoMod(b []byte) ([]Dep, error) {
	var out []Dep
	block, sawModule := "", false
	for i, raw := range lines(b) {
		l := raw
		if c := strings.Index(l, "//"); c >= 0 {
			l = l[:c]
		}
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		if block != "" {
			if l == ")" {
				block = ""
				continue
			}
			if block == "require" {
				d, err := goRequire(l, i+1)
				if err != nil {
					return nil, err
				}
				out = append(out, d)
			}
			continue
		}
		verb, rest, _ := strings.Cut(l, " ")
		rest = strings.TrimSpace(rest)
		switch {
		case strings.HasPrefix(l, "module"):
			sawModule = true
		case rest == "(":
			block = verb
		case verb == "require":
			d, err := goRequire(rest, i+1)
			if err != nil {
				return nil, err
			}
			out = append(out, d)
		}
	}
	if block != "" || !sawModule {
		return nil, errMalformed
	}
	return sortDeps(out), nil
}

func goRequire(l string, line int) (Dep, error) {
	f := strings.Fields(l)
	if len(f) != 2 {
		return Dep{}, errMalformed
	}
	return Dep{Name: unquote(f[0]), Version: f[1], Line: line}, nil
}
