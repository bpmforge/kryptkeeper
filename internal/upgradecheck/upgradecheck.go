// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package upgradecheck answers "what will 2.0 change for this install" (D-375).
// Checks are a registered list so the 2.0 design can add to it; each reads one
// small source and returns affected names, never record bodies, so nothing
// secret can reach the report.
package upgradecheck

import (
	"context"
	"sort"
	"strings"
	"unicode"
)

// DefaultTenant mirrors the hub's tenant for rows stamped "".
const DefaultTenant = "default"

// maxNames bounds one finding's name list; Count still carries the total.
const maxNames = 50

const maxNameLen = 80

// Scope is whose view the report is for. All is the instance-wide view
// (single-tenant hubs and platform super-admins); otherwise Tenant limits it.
type Scope struct {
	Tenant string
	All    bool
}

// Visible reports whether a row stamped with tenant belongs in the scope.
func (s Scope) Visible(tenant string) bool {
	return s.All || normTenant(tenant) == normTenant(s.Tenant)
}

func normTenant(t string) string {
	if t == "" {
		return DefaultTenant
	}
	return t
}

// Item is one affected thing. Name must not carry secrets.
type Item struct {
	Name   string
	Tenant string
}

// Check is one registered readiness check.
type Check struct {
	ID     string
	Title  string
	Action string
	// Global marks instance-wide data with no tenant column (agents, plugins):
	// only an All scope sees it.
	Global bool
	List   func(ctx context.Context, scope Scope) ([]Item, error)
}

// Finding is one report line.
type Finding struct {
	ID     string   `json:"id"`
	Title  string   `json:"title"`
	Count  int      `json:"count"`
	Names  []string `json:"names"`
	Action string   `json:"action"`
}

// Report lists the findings with a non-zero count, and the ids of checks that
// could not run, so a broken check never reads as "nothing to do".
type Report struct {
	Findings  []Finding `json:"findings"`
	Unchecked []string  `json:"unchecked"`
}

// Registry is an ordered list of checks.
type Registry struct{ checks []Check }

// Register appends checks; order is report order.
func (r *Registry) Register(c ...Check) { r.checks = append(r.checks, c...) }

// Run executes every check for the scope. Rows outside the scope are dropped
// here as well as in the sources, so a lax source cannot leak across tenants.
func (r *Registry) Run(ctx context.Context, scope Scope) Report {
	rep := Report{Findings: []Finding{}, Unchecked: []string{}}
	for _, c := range r.checks {
		if c.Global && !scope.All {
			continue
		}
		items, err := c.List(ctx, scope)
		if err != nil {
			rep.Unchecked = append(rep.Unchecked, c.ID)
			continue
		}
		seen := map[string]bool{}
		var names []string
		for _, it := range items {
			if !c.Global && !scope.Visible(it.Tenant) {
				continue
			}
			n := cleanName(it.Name)
			if n == "" || seen[n] {
				continue
			}
			seen[n] = true
			names = append(names, n)
		}
		if len(names) == 0 {
			continue
		}
		sort.Strings(names)
		f := Finding{ID: c.ID, Title: c.Title, Count: len(names), Action: c.Action, Names: names}
		if len(f.Names) > maxNames {
			f.Names = f.Names[:maxNames]
		}
		rep.Findings = append(rep.Findings, f)
	}
	return rep
}

// cleanName keeps a name to one printable line so it cannot forge terminal
// output in `doctor upgrade` or break the banner.
func cleanName(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, strings.TrimSpace(s))
	if r := []rune(s); len(r) > maxNameLen {
		s = string(r[:maxNameLen])
	}
	return s
}
