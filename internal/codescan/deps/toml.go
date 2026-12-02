// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import "strings"

// tomlPackages reads the [[package]] tables of a poetry.lock or Cargo.lock
// with a line scanner: only top-level `name = "..."` and `version = "..."`
// keys of each table are read. It is not a TOML parser; any other shape is
// ignored, and a package table without a name or an unterminated string is an
// error.
func tomlPackages(b []byte) ([]Dep, error) {
	var out []Dep
	var cur *Dep
	inPkg := false
	flush := func() error {
		if cur == nil {
			return nil
		}
		if cur.Name == "" {
			return errMalformed
		}
		out = append(out, *cur)
		cur = nil
		return nil
	}
	for i, raw := range lines(b) {
		l := strings.TrimSpace(raw)
		if l == "" || l[0] == '#' {
			continue
		}
		if l[0] == '[' {
			if err := flush(); err != nil {
				return nil, err
			}
			inPkg = l == "[[package]]"
			if inPkg {
				cur = &Dep{Line: i + 1}
			}
			continue
		}
		if !inPkg {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		switch strings.TrimSpace(k) {
		case "name", "version":
			s, ok := tomlString(strings.TrimSpace(v))
			if !ok {
				return nil, errMalformed
			}
			if strings.TrimSpace(k) == "name" {
				cur.Name, cur.Line = s, i+1
			} else {
				cur.Version = s
			}
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return sortDeps(out), nil
}

// tomlString reads a basic or literal string, ignoring a trailing comment.
func tomlString(v string) (string, bool) {
	if v == "" || (v[0] != '"' && v[0] != '\'') {
		return "", false
	}
	end := strings.IndexByte(v[1:], v[0])
	if end < 0 {
		return "", false
	}
	return v[1 : end+1], true
}
