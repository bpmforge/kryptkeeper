// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package rules

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
)

// ReferencePath is where the generated rule reference lives, relative to the
// repository root. The generator writes it and the drift test reads it.
const ReferencePath = "docs/ops/CODE_SCANNING_RULES.md"

// Reference renders the rule set as the Markdown rule reference. It reads
// only the embedded rules, so the page cannot describe a rule the scanner
// does not have. Output is deterministic: groups and rows are sorted.
func Reference(rs *Set) []byte {
	var b bytes.Buffer
	fmt.Fprintf(&b, "# Code scanning rule reference\n\n")
	fmt.Fprintf(&b, "<!-- Generated from internal/codescan/rules by scripts/codescan/gen-rule-reference.go. Do not edit by hand. -->\n\n")
	fmt.Fprintf(&b, "Rule set version `%s`, %d rules. The scanner prints this version in every report. ", rs.RulesetVersion, len(rs.Rules))
	fmt.Fprintf(&b, "How to run the scanner and what the findings mean is in [CODE_SCANNING.md](CODE_SCANNING.md).\n\n")
	fmt.Fprintf(&b, "A rule id (`KK0101`) names one rule and is what a baseline entry and a suppression comment can refer to. ")
	fmt.Fprintf(&b, "A finding code (`code.broken_hash`) groups related rules and is what a severity override, a suppression comment and the hub's findings list use. ")
	fmt.Fprintf(&b, "Severity is the default; a rule can raise or lower it for a particular hit, and `rules.severity` in `.kryptkeeper-scan.yaml` overrides it for a code. ")
	fmt.Fprintf(&b, "A rule with a condition fires only when the crypto policy profile refuses the algorithm it found: `below_floor` for an algorithm or size under the profile's minimum, `quantum_vulnerable` for an algorithm a quantum computer breaks.\n")

	groups, order := groupByLanguage(rs.Rules)
	for _, name := range order {
		rules := groups[name]
		fmt.Fprintf(&b, "\n## %s\n\n", groupTitle(name))
		fmt.Fprintf(&b, "| Id | Code | Severity | Confidence | Title | Condition | References |\n")
		fmt.Fprintf(&b, "|---|---|---|---|---|---|---|\n")
		for _, r := range rules {
			cond := "-"
			if r.Condition != "" {
				cond = "`" + r.Condition + "`"
			}
			fmt.Fprintf(&b, "| %s | `%s` | %s | %s | %s | %s | %s |\n",
				r.ID, r.Code, r.Severity, r.Confidence, cell(r.Title), cond, cell(strings.Join(r.References, "; ")))
		}
		for _, r := range rules {
			fmt.Fprintf(&b, "\n### %s %s\n\n", r.ID, r.Title)
			fmt.Fprintf(&b, "%s\n", strings.TrimSpace(r.Message))
			if r.Fix != nil {
				fmt.Fprintf(&b, "\nSARIF fix suggestion: `%s`.\n", r.Fix.Kind)
			}
			for _, lang := range guidanceKeys(r) {
				fmt.Fprintf(&b, "\n**Guidance (%s):** %s\n", lang, strings.Join(strings.Fields(r.Guidance[lang]), " "))
			}
		}
	}
	return b.Bytes()
}

// groupByLanguage buckets rules by their language list. The "any" group comes
// first, then the rest alphabetically; rows inside a group sort by id.
func groupByLanguage(all []Rule) (map[string][]Rule, []string) {
	groups := map[string][]Rule{}
	for _, r := range all {
		langs := append([]string(nil), r.Languages...)
		sort.Strings(langs)
		key := strings.Join(langs, ", ")
		groups[key] = append(groups[key], r)
	}
	order := make([]string, 0, len(groups))
	for k := range groups {
		order = append(order, k)
		sort.Slice(groups[k], func(i, j int) bool { return groups[k][i].ID < groups[k][j].ID })
	}
	sort.Slice(order, func(i, j int) bool {
		if (order[i] == "any") != (order[j] == "any") {
			return order[i] == "any"
		}
		return order[i] < order[j]
	})
	return groups, order
}

var languageTitles = map[string]string{
	"any":        "Any language",
	"csharp":     "C#",
	"go":         "Go",
	"java":       "Java",
	"javascript": "JavaScript",
	"python":     "Python",
}

func groupTitle(key string) string {
	parts := strings.Split(key, ", ")
	for i, p := range parts {
		if t, ok := languageTitles[p]; ok {
			parts[i] = t
		} else if p == "typescript" {
			parts[i] = "TypeScript"
		}
	}
	return strings.Join(parts, " and ")
}

func guidanceKeys(r Rule) []string {
	keys := make([]string, 0, len(r.Guidance))
	for k := range r.Guidance {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// cell makes text safe inside a Markdown table cell.
func cell(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "-"
	}
	return strings.ReplaceAll(s, "|", `\|`)
}
