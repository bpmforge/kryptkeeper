// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"path"
	"strings"
)

// ignoreRule is one parsed gitignore (or config exclude) line.
type ignoreRule struct {
	negate   bool
	dirOnly  bool
	anchored bool // the pattern had a slash other than a trailing one
	segs     []string
}

// parseIgnoreRule parses one line; ok is false for blanks and comments.
func parseIgnoreRule(line string) (ignoreRule, bool) {
	line = strings.TrimSuffix(line, "\r")
	// Trailing spaces are dropped unless escaped.
	for strings.HasSuffix(line, " ") && !strings.HasSuffix(line, `\ `) {
		line = line[:len(line)-1]
	}
	if line == "" || line[0] == '#' {
		return ignoreRule{}, false
	}
	var r ignoreRule
	if line[0] == '!' {
		r.negate = true
		line = line[1:]
	}
	if strings.HasSuffix(line, "/") {
		r.dirOnly = true
		line = strings.TrimRight(line, "/")
	}
	if line == "" {
		return ignoreRule{}, false
	}
	r.anchored = strings.Contains(line, "/")
	line = strings.TrimPrefix(line, "/")
	if line == "" {
		return ignoreRule{}, false
	}
	// Consecutive ** add nothing and would only cost time.
	for _, s := range strings.Split(line, "/") {
		if s == "" || (s == "**" && len(r.segs) > 0 && r.segs[len(r.segs)-1] == "**") {
			continue
		}
		r.segs = append(r.segs, s)
	}
	if len(r.segs) == 0 {
		return ignoreRule{}, false
	}
	return r, true
}

// parseIgnoreFile parses a whole .gitignore body.
func parseIgnoreFile(body string) []ignoreRule {
	var out []ignoreRule
	for _, l := range strings.Split(body, "\n") {
		if r, ok := parseIgnoreRule(l); ok {
			out = append(out, r)
		}
	}
	return out
}

// matches reports whether the rule's pattern matches rel (slash-separated,
// relative to the rule's base), ignoring negation.
func (r ignoreRule) matches(rel string, isDir bool) bool {
	if r.dirOnly && !isDir {
		return false
	}
	segs := strings.Split(rel, "/")
	if !r.anchored {
		// A slash-free pattern matches the entry's own name at any depth.
		ok, err := path.Match(r.segs[0], segs[len(segs)-1])
		return err == nil && ok
	}
	return matchSegs(r.segs, segs)
}

// matchSegs matches pattern segments against path segments. A "**" segment
// matches zero or more directories, except as the last segment, where it
// matches one or more (so "a/**" is everything inside a).
func matchSegs(pat, segs []string) bool {
	memo := make([][]int8, len(pat)+1)
	for i := range memo {
		memo[i] = make([]int8, len(segs)+1)
	}
	var rec func(pi, si int) bool
	rec = func(pi, si int) bool {
		if m := memo[pi][si]; m != 0 {
			return m > 0
		}
		res := false
		switch {
		case pi == len(pat):
			res = si == len(segs)
		case pat[pi] == "**" && pi == len(pat)-1:
			res = si < len(segs)
		case pat[pi] == "**":
			for k := si; k <= len(segs) && !res; k++ {
				res = rec(pi+1, k)
			}
		case si < len(segs):
			ok, err := path.Match(pat[pi], segs[si])
			res = err == nil && ok && rec(pi+1, si+1)
		}
		if res {
			memo[pi][si] = 1
		} else {
			memo[pi][si] = -1
		}
		return res
	}
	return rec(0, 0)
}

// ignoreSet is the rules of one directory's .gitignore (or the config's).
type ignoreSet struct {
	base  string // directory the rules are relative to, "" for the root
	rules []ignoreRule
}

// ignored evaluates sets outermost first; the last matching rule wins, so a
// deeper .gitignore overrides a shallower one and a later line overrides an
// earlier one.
func ignored(sets []ignoreSet, rel string, isDir bool) bool {
	res := false
	for _, s := range sets {
		sub := rel
		if s.base != "" {
			if !strings.HasPrefix(rel, s.base+"/") {
				continue
			}
			sub = rel[len(s.base)+1:]
		}
		for _, r := range s.rules {
			if r.matches(sub, isDir) {
				res = !r.negate
			}
		}
	}
	return res
}
