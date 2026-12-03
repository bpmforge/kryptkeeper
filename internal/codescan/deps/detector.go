// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"context"
	"errors"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/catalogue"
	"kryptkeeper/internal/codescan/rules"
)

// Rule ids (rules/deps.yaml).
const (
	ruleDeprecated = "KK0401"
	ruleNoPQC      = "KK0402"
)

type format struct {
	ecosystem string
	parse     func([]byte) ([]Dep, error)
}

var exact = map[string]format{
	"go.mod":             {"go", parseGoMod},
	"package-lock.json":  {"npm", parsePackageLock},
	"pnpm-lock.yaml":     {"npm", parsePnpmLock},
	"yarn.lock":          {"npm", parseYarnLock},
	"poetry.lock":        {"pypi", parsePoetryLock},
	"Pipfile.lock":       {"pypi", parsePipfileLock},
	"pom.xml":            {"maven", parsePom},
	"gradle.lockfile":    {"maven", parseGradleLock},
	"packages.lock.json": {"nuget", parseNugetLock},
	"Cargo.lock":         {"cargo", parseCargoLock},
}

func formatOf(p string) (format, bool) {
	base := path.Base(p)
	if f, ok := exact[base]; ok {
		return f, true
	}
	switch {
	case strings.HasPrefix(base, "requirements") && strings.HasSuffix(base, ".txt"):
		return format{"pypi", parseRequirements}, true
	case strings.HasSuffix(base, ".csproj"):
		return format{"nuget", parseCsproj}, true
	}
	return format{}, false
}

type detector struct {
	cat *catalogue.Catalogue
	// calls caches the call paths found under a directory, so a repository
	// with several lock files reads its source once per directory.
	mu    sync.Mutex
	calls map[string][]string
}

// New returns the dependency detector. It reads files only; it runs no tool
// and makes no network call, and it looks up no vulnerability data.
func New(cat *catalogue.Catalogue) codescan.Detector {
	return &detector{cat: cat, calls: map[string][]string{}}
}

func (*detector) Name() string { return "deps" }

func (*detector) Accepts(f *codescan.File) bool {
	_, ok := formatOf(f.Path)
	return ok
}

// Detect never returns an error that carries file content.
func (d *detector) Detect(ctx context.Context, f *codescan.File, rs *rules.Set) (hits []codescan.Hit, err error) {
	defer func() {
		if recover() != nil {
			hits, err = nil, errors.New("deps: internal error")
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fm, ok := formatOf(f.Path)
	if !ok {
		return nil, nil
	}
	if len(f.Content) > maxInput {
		return nil, errTooLarge
	}
	parsed, err := fm.parse(f.Content)
	if err != nil {
		return nil, err
	}
	judged := map[string]bool{}
	for _, dep := range parsed {
		e, ok := d.cat.Lookup(fm.ecosystem, dep.Name)
		if !ok {
			continue
		}
		line := max(dep.Line, 1)
		usage := &codescan.Usage{Kind: "dependency", Library: dep.Name, Version: dep.Version, Ecosystem: fm.ecosystem}
		base := codescan.Hit{Line: line, Column: 1, Usage: usage}
		// One finding per library per file, however many versions the lock holds.
		if judged[e.Ecosystem+"\x00"+e.Name] {
			hits = append(hits, base)
			continue
		}
		judged[e.Ecosystem+"\x00"+e.Name] = true
		var ids []string
		if e.Status == catalogue.StatusDeprecated || e.Status == catalogue.StatusUnmaintained {
			ids = append(ids, ruleDeprecated)
		}
		if e.PQC == catalogue.PQCNone && (e.HasPurpose("signature") || e.HasPurpose("key_exchange")) &&
			callsKeyAPI(e, d.sourceCalls(ctx, f)) {
			ids = append(ids, ruleNoPQC)
		}
		if len(ids) == 0 {
			hits = append(hits, base)
			continue
		}
		for i, r := range ids {
			h := base
			h.RuleID, h.Statement = r, r+":"+fm.ecosystem+":"+e.Name
			if i > 0 {
				h.Usage = nil // one usage per dependency
			}
			if r == ruleDeprecated {
				if rule, ok := rs.ByID(r); ok {
					h.Message = e.WithReplacement(rule.Message)
				}
			}
			hits = append(hits, h)
		}
	}
	return hits, nil
}

// sourceCalls is the call paths of the source beside the manifest and below
// it, read once per directory.
func (d *detector) sourceCalls(ctx context.Context, f *codescan.File) []string {
	dir := filepath.Dir(f.Abs)
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, ok := d.calls[dir]; ok {
		return c
	}
	c := calledPaths(ctx, dir)
	if ctx.Err() == nil {
		d.calls[dir] = c
	}
	return c
}
