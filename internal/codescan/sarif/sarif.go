// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package sarif writes a scan Result as SARIF 2.1.0 for GitHub code scanning.
// It never emits snippets, context regions or any repository text (D-346).
package sarif

import (
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

const (
	schemaURI      = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
	informationURI = "https://kryptkeeper.dev/docs/code-scan"
	toolName       = "kryptkeeper-scan"
	srcRootID      = "%SRCROOT%"
	fingerprintKey = "kryptkeeper/v1"
)

// Options configure Write.
type Options struct {
	// SrcRoot is the absolute scan root; when set it becomes the %SRCROOT% base.
	SrcRoot string
	// NewOnly leaves out baselined and suppressed findings. GitHub code
	// scanning ignores baselineState and in-source suppressions, so without it
	// every accepted finding shows as an open alert.
	NewOnly bool
}

type log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []run  `json:"runs"`
}

type run struct {
	Tool               tool               `json:"tool"`
	OriginalURIBaseIDs map[string]uriBase `json:"originalUriBaseIds,omitempty"`
	Results            []result           `json:"results"`
	Properties         map[string]any     `json:"properties,omitempty"`
}

type uriBase struct {
	URI string `json:"uri"`
}

type tool struct {
	Driver driver `json:"driver"`
}

type driver struct {
	Name            string         `json:"name"`
	Version         string         `json:"version"`
	SemanticVersion string         `json:"semanticVersion"`
	InformationURI  string         `json:"informationUri"`
	Rules           []rule         `json:"rules"`
	Properties      map[string]any `json:"properties"`
}

type text struct {
	Text string `json:"text"`
}

type help struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type rule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     text           `json:"shortDescription"`
	FullDescription      text           `json:"fullDescription"`
	Help                 help           `json:"help"`
	DefaultConfiguration config         `json:"defaultConfiguration"`
	Properties           map[string]any `json:"properties"`
}

type config struct {
	Level string `json:"level"`
}

type result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             text              `json:"message"`
	Locations           []location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	BaselineState       string            `json:"baselineState"`
	Suppressions        []suppression     `json:"suppressions,omitempty"`
	Fixes               []fix             `json:"fixes,omitempty"`
	Properties          map[string]any    `json:"properties"`
}

type location struct {
	PhysicalLocation physicalLocation `json:"physicalLocation"`
}

type physicalLocation struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Region           *region          `json:"region,omitempty"`
}

type artifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type region struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn,omitempty"`
	EndLine     int `json:"endLine,omitempty"`
	EndColumn   int `json:"endColumn,omitempty"`
}

type suppression struct {
	Kind          string `json:"kind"`
	Justification string `json:"justification"`
}

type fix struct {
	Description     text             `json:"description"`
	ArtifactChanges []artifactChange `json:"artifactChanges"`
}

type artifactChange struct {
	ArtifactLocation artifactLocation `json:"artifactLocation"`
	Replacements     []replacement    `json:"replacements"`
}

type replacement struct {
	DeletedRegion   region `json:"deletedRegion"`
	InsertedContent text   `json:"insertedContent"`
}

// levelFor maps a severity to a SARIF level and, except for info, a GitHub
// security-severity score. Info has none so GitHub does not rank the
// migration denominator as a vulnerability.
func levelFor(sev string) (level, score string) {
	switch sev {
	case "critical":
		return "error", "9.5"
	case "high":
		return "error", "8.0"
	case "medium":
		return "warning", "5.5"
	case "low":
		return "note", "3.0"
	}
	return "note", ""
}

// Write encodes res as one SARIF run. rs supplies the full rule catalogue.
func Write(w io.Writer, res *codescan.Result, rs *rules.Set, opts Options) error {
	if res == nil || rs == nil {
		return fmt.Errorf("sarif: result and rule set are required")
	}
	if len(rs.Rules) > MaxRulesPerRun {
		return fmt.Errorf("sarif: %d rules exceed the GitHub limit of %d", len(rs.Rules), MaxRulesPerRun)
	}
	index := make(map[string]int, len(rs.Rules))
	drules := make([]rule, len(rs.Rules))
	for i := range rs.Rules {
		index[rs.Rules[i].ID] = i
		drules[i] = ruleOf(&rs.Rules[i])
	}

	findings := res.Findings
	if opts.NewOnly {
		findings = make([]codescan.Finding, 0, len(res.Findings))
		for _, f := range res.Findings {
			if f.BaselineState == codescan.BaselineNew && f.Suppression == nil {
				findings = append(findings, f)
			}
		}
	}
	keep := selectResults(findings)
	results := make([]result, 0, len(keep))
	for _, i := range keep {
		f := &findings[i]
		ri, ok := index[f.RuleID]
		if !ok {
			return fmt.Errorf("sarif: finding for unknown rule %s", f.RuleID)
		}
		results = append(results, resultOf(f, ri))
	}

	r := run{
		Tool: tool{Driver: driver{
			Name: toolName, Version: res.ScannerVersion, SemanticVersion: res.ScannerVersion,
			InformationURI: informationURI, Rules: drules,
			Properties: map[string]any{
				"ruleset_version": res.RulesetVersion,
				"policy_version":  res.PolicyVersion,
				"profile":         res.Profile,
			},
		}},
		Results: results,
	}
	if opts.SrcRoot != "" {
		u := url.URL{Scheme: "file", Path: strings.TrimRight(opts.SrcRoot, "/") + "/"}
		r.OriginalURIBaseIDs = map[string]uriBase{srcRootID: {URI: u.String()}}
	}
	if len(results) < len(findings) {
		r.Properties = map[string]any{"truncated": true, "results_total": len(findings)}
	}

	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	return enc.Encode(log{Schema: schemaURI, Version: "2.1.0", Runs: []run{r}})
}

// selectResults returns the indexes to emit, in the original order. Over the
// cap, the highest severities win, then path order (findings arrive sorted by
// path, line, rule, so index order is the tie-break).
func selectResults(fs []codescan.Finding) []int {
	idx := make([]int, len(fs))
	for i := range idx {
		idx[i] = i
	}
	if len(fs) <= MaxResultsPerRun {
		return idx
	}
	sort.SliceStable(idx, func(a, b int) bool {
		return rules.SeverityRank(fs[idx[a]].Severity) > rules.SeverityRank(fs[idx[b]].Severity)
	})
	idx = idx[:MaxResultsPerRun]
	sort.Ints(idx)
	return idx
}

func ruleOf(r *rules.Rule) rule {
	level, score := levelFor(r.Severity)
	tags := []string{"security", "cryptography", r.Code}
	if len(tags) > MaxTagsPerRule {
		tags = tags[:MaxTagsPerRule]
	}
	props := map[string]any{"tags": tags}
	if score != "" {
		props["security-severity"] = score
	}
	txt, md := helpOf(r)
	return rule{
		ID: r.ID, Name: r.Code,
		ShortDescription:     text{r.Title},
		FullDescription:      text{r.Message},
		Help:                 help{Text: txt, Markdown: md},
		DefaultConfiguration: config{Level: level},
		Properties:           props,
	}
}

// helpOf renders every guidance section (default first, then languages in
// name order) followed by the references.
func helpOf(r *rules.Rule) (plain, md string) {
	keys := make([]string, 0, len(r.Guidance))
	for k := range r.Guidance {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if (keys[i] == "default") != (keys[j] == "default") {
			return keys[i] == "default"
		}
		return keys[i] < keys[j]
	})
	var p, m strings.Builder
	for _, k := range keys {
		g := strings.TrimSpace(r.Guidance[k])
		title := k
		if k == "default" {
			title = "All languages"
		}
		fmt.Fprintf(&p, "%s: %s\n\n", title, g)
		fmt.Fprintf(&m, "### %s\n\n%s\n\n", title, g)
	}
	if len(r.References) > 0 {
		p.WriteString("References:\n")
		m.WriteString("### References\n\n")
		for _, ref := range r.References {
			fmt.Fprintf(&p, "- %s\n", ref)
			fmt.Fprintf(&m, "- [%s](%s)\n", ref, ref)
		}
	}
	return strings.TrimSpace(p.String()), strings.TrimSpace(m.String())
}

func resultOf(f *codescan.Finding, ruleIndex int) result {
	level, _ := levelFor(f.Severity)
	msg := f.Message
	if f.Algorithm != "" {
		if f.KeyBits > 0 {
			msg += " (algorithm " + f.Algorithm + ", " + strconv.Itoa(f.KeyBits) + " bits)"
		} else {
			msg += " (algorithm " + f.Algorithm + ")"
		}
	}
	line := max(f.Line, 1)
	loc := artifactLocation{URI: uriOf(f.Path), URIBaseID: srcRootID}
	rg := &region{StartLine: line}
	if f.Column > 0 {
		rg.StartColumn = f.Column
	}
	props := map[string]any{
		"confidence": f.Confidence, "code": f.Code, "severity": f.Severity,
	}
	if f.Algorithm != "" {
		props["algorithm"] = f.Algorithm
	}
	if f.KeyBits > 0 {
		props["key_bits"] = f.KeyBits
	}
	if f.Function != "" {
		props["function"] = f.Function
	}
	res := result{
		RuleID: f.RuleID, RuleIndex: ruleIndex, Level: level, Message: text{msg},
		Locations:           []location{{PhysicalLocation: physicalLocation{ArtifactLocation: loc, Region: rg}}},
		PartialFingerprints: map[string]string{fingerprintKey: f.Fingerprint},
		BaselineState:       f.BaselineState,
		Properties:          props,
	}
	if f.Suppression != nil {
		res.Suppressions = []suppression{{Kind: "inSource", Justification: f.Suppression.Reason}}
	}
	if f.Fix != nil {
		fr := f.Fix.Region
		res.Fixes = []fix{{
			Description: text{f.Fix.Description},
			ArtifactChanges: []artifactChange{{
				ArtifactLocation: loc,
				Replacements: []replacement{{
					DeletedRegion:   region{StartLine: max(fr.StartLine, 1), StartColumn: max(fr.StartColumn, 1), EndLine: max(fr.EndLine, 1), EndColumn: max(fr.EndColumn, 1)},
					InsertedContent: text{f.Fix.Insert},
				}},
			}},
		}}
	}
	return res
}

// uriOf percent-encodes a slash-separated relative path.
func uriOf(p string) string { return (&url.URL{Path: p}).String() }
