// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"kryptkeeper/internal/codescan/config"
	"kryptkeeper/internal/codescan/rules"
	"kryptkeeper/internal/cryptopolicy"
)

const suppressionRuleID = "KK0000"

// pending is a hit on its way to becoming a Finding.
type pending struct {
	hit  Hit
	rule *rules.Rule
	// unsuppressible marks the engine's own KK0000 hits.
	unsuppressible bool
	fp             string
}

// Run scans opts.Root and returns the judged result. It never executes
// anything from the tree and opens no network connection.
func Run(ctx context.Context, opts Options) (*Result, error) {
	opts = withDefaults(opts)
	rs := opts.Rules
	if rs == nil {
		var err error
		if rs, err = rules.Load(); err != nil {
			return nil, err
		}
	}
	kk0, ok := rs.ByID(suppressionRuleID)
	if !ok {
		return nil, fmt.Errorf("codescan: rule set has no %s", suppressionRuleID)
	}
	cfg := opts.Config
	profile := opts.Profile
	if profile == "" {
		profile = cfg.Profile
	}
	policy, ok := cryptopolicy.ProfileByName(profile)
	if !ok {
		return nil, fmt.Errorf("codescan: unknown profile %q", profile)
	}
	now := opts.Now()
	absRoot, err := filepath.Abs(opts.Root)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(absRoot)
	if err != nil {
		return nil, fmt.Errorf("codescan: %w", err)
	}
	defer root.Close()

	cands, skipped, err := walk(root, absRoot, cfg)
	if err != nil {
		return nil, fmt.Errorf("codescan: %w", err)
	}

	res := &Result{
		SchemaVersion:  SchemaVersion,
		ScannerVersion: opts.ScannerVersion,
		RulesetVersion: rs.RulesetVersion,
		PolicyVersion:  cryptopolicy.Version,
		Profile:        profile,
		Findings:       []Finding{},
		Usages:         []Usage{},
	}
	disabled := map[string]bool{}
	for _, d := range cfg.Rules.Disable {
		disabled[d] = true
	}

	for _, c := range cands {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		f := &File{Path: c.rel, Abs: absOf(absRoot, c.rel), Language: c.lang, Test: c.test,
			GoModule: c.gomod.path, GoModuleDir: c.gomod.dir}
		var dets []Detector
		for _, d := range opts.Detectors {
			if d.Accepts(f) {
				dets = append(dets, d)
			}
		}
		if len(dets) == 0 {
			continue
		}
		limit := opts.MaxFileBytes
		if c.isKey {
			limit = opts.MaxKeyContainerBytes
		}
		switch {
		case c.size < 0:
			skipped = append(skipped, Skipped{c.rel, SkipNotRegular})
			continue
		case c.size > limit:
			skipped = append(skipped, Skipped{c.rel, SkipTooLarge})
			continue
		}
		content, err := readFile(root, c.rel, limit)
		if errors.Is(err, errTooLarge) {
			skipped = append(skipped, Skipped{c.rel, SkipTooLarge})
			continue
		}
		if err != nil {
			skipped = append(skipped, Skipped{c.rel, SkipReadError})
			continue
		}
		f.Content = content
		res.Summary.FilesScanned++

		var hits []Hit
		for _, d := range dets {
			h, reason, degraded := runDetector(ctx, d, f, rs, opts.FileDeadline)
			if degraded {
				res.Summary.Degraded = append(res.Summary.Degraded, c.rel)
			}
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if reason != "" {
				skipped = append(skipped, Skipped{c.rel, reason})
				continue
			}
			hits = append(hits, h...)
		}

		// Wrappers: only when one is configured for this language, so a
		// repository without one never raises code.wrapper_bypass.
		var inWrapper bool
		var wrapperMsg string
		if prefixes := wrapperPrefixes(cfg, c.lang); len(prefixes) > 0 {
			info := describe(dets, f, prefixes)
			if inWrapper = insideWrapper(info.Package, prefixes); !inWrapper {
				hits = append(hits, bypassHits(hits, rs)...)
				wrapperMsg = " Use the approved wrapper: " + strings.Join(prefixes, ", ") + "."
				res.Usages = append(res.Usages, wrapperUsages(info.WrapperCalls, prefixes, c.rel, c.lang)...)
			}
		}

		var pend []pending
		for _, h := range hits {
			// A hit with no rule is an inventory entry only: a crypto use no
			// rule judges, recorded so the CBOM counts it (algorithm unknown
			// when unresolved, never a pass).
			if h.RuleID != "" {
				r, ok := rs.ByID(h.RuleID)
				if !ok {
					return nil, fmt.Errorf("codescan: detector emitted unknown rule %s in %s", h.RuleID, c.rel)
				}
				pend = append(pend, pending{hit: h, rule: r})
			}
			if h.Usage != nil {
				u := *h.Usage
				u.Path, u.Line = c.rel, orInt(u.Line, h.Line)
				if u.Language == "" {
					u.Language = c.lang
				}
				res.Usages = append(res.Usages, u)
			}
		}
		markers := parseMarkers(content)
		for _, m := range markers {
			if m.Reason == "" || len(m.IDs) == 0 {
				pend = append(pend, pending{rule: kk0, unsuppressible: true,
					hit: Hit{RuleID: kk0.ID, Line: m.Line, Column: 1, Statement: m.Text}})
			}
		}
		sort.SliceStable(pend, func(i, j int) bool {
			a, b := pend[i].hit, pend[j].hit
			if a.Line != b.Line {
				return a.Line < b.Line
			}
			if a.Column != b.Column {
				return a.Column < b.Column
			}
			return a.RuleID < b.RuleID
		})
		fps := make([]string, len(pend))
		for i, p := range pend {
			fps[i] = fingerprint(p.hit.RuleID, c.rel, p.hit.Function, p.hit.Statement)
		}
		disambiguate(fps)

		for i, p := range pend {
			if disabled[p.rule.ID] || disabled[p.rule.Code] {
				continue
			}
			if inWrapper && p.rule.Code == codeHomemade {
				continue // the wrapper is where crypto belongs
			}
			if !conditionHolds(p.rule.Condition, p.hit, policy, now) {
				continue
			}
			fd := Finding{
				RuleID: p.rule.ID, Code: p.rule.Code, Severity: p.rule.Severity, Confidence: p.rule.Confidence,
				Path: c.rel, Line: p.hit.Line, Column: p.hit.Column, Language: c.lang, Function: p.hit.Function,
				Algorithm: p.hit.Algorithm, Mode: p.hit.Mode, Curve: p.hit.Curve, KeyBits: p.hit.KeyBits,
				Message: p.rule.Message, Fingerprint: fps[i], SPKISHA256: p.hit.SPKISHA256,
				BaselineState: BaselineNew, Test: c.test, WrapperCode: inWrapper,
			}
			if p.hit.Message != "" {
				fd.Message = p.hit.Message
			}
			if p.rule.ID == ruleWrapperBypass {
				fd.Message += wrapperMsg
			}
			if p.rule.Fix != nil {
				fd.Fix = p.hit.Fix
			}
			if p.hit.Severity != "" && rules.SeverityRank(p.hit.Severity) >= 0 {
				fd.Severity = p.hit.Severity
				if inWrapper {
					fd.Severity = strictest(p.rule.Severity, p.hit.Severity) // never a test-path downgrade
				}
			}
			if p.hit.Confidence != "" {
				fd.Confidence = p.hit.Confidence
			}
			if o, ok := cfg.Rules.Severity[p.rule.Code]; ok && o != fd.Severity && (!inWrapper || strictest(fd.Severity, o) == o) {
				fd.SeverityOverridden, fd.Severity = fd.Severity, o
			}
			if !p.unsuppressible {
				for _, m := range markers {
					if m.covers(p.hit.Line, p.rule.ID, p.rule.Code) {
						fd.Suppression = &Suppression{Kind: "inSource", Reason: m.Reason}
						break
					}
				}
			}
			res.Findings = append(res.Findings, fd)
		}
	}

	sort.Slice(skipped, func(i, j int) bool { return skipped[i].Path < skipped[j].Path })
	if skipped == nil {
		skipped = []Skipped{}
	}
	res.Summary.Skipped = skipped
	res.Summary.Degraded = sortedUnique(res.Summary.Degraded)
	for _, s := range skipped {
		switch s.Reason {
		case SkipReadError, SkipDeadline, SkipParseError, SkipSymlinkOutside:
			res.Summary.Partial = true
		}
	}
	sort.SliceStable(res.Findings, func(i, j int) bool {
		a, b := res.Findings[i], res.Findings[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.RuleID < b.RuleID
	})
	if err := applyBaseline(res, opts, absRoot, rs.RulesetVersion); err != nil {
		return nil, err
	}
	summarise(res)
	return res, nil
}

func orInt(a, b int) int {
	if a != 0 {
		return a
	}
	return b
}

func withDefaults(o Options) Options {
	if o.Config == nil {
		o.Config = config.Default()
	}
	if o.MaxFileBytes <= 0 {
		o.MaxFileBytes = defaultMaxFile
	}
	if o.MaxKeyContainerBytes <= 0 {
		o.MaxKeyContainerBytes = defaultMaxKeyContainer
	}
	if o.FileDeadline <= 0 {
		o.FileDeadline = 5 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return o
}

var errTooLarge = errors.New("file grew past its size cap")

// readFile reads through the Root and refuses to read more than limit bytes,
// in case the file grew after the walk.
func readFile(root *os.Root, rel string, limit int64) ([]byte, error) {
	f, err := root.Open(rel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errTooLarge
	}
	return b, nil
}

type detectResult struct {
	hits []Hit
	err  error
}

// runDetector calls one detector under the per-file deadline. The detector
// runs in its own goroutine so that a detector that ignores its context
// cannot hold the scan; a panic is recovered. reason is a Skip* word, or "".
// degraded is true when the detector returned ErrDegraded with its hits.
func runDetector(ctx context.Context, d Detector, f *File, rs *rules.Set, deadline time.Duration) (hits []Hit, reason string, degraded bool) {
	dctx, cancel := context.WithTimeout(ctx, deadline)
	defer cancel()
	ch := make(chan detectResult, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- detectResult{err: fmt.Errorf("detector %s panicked: %v", d.Name(), r)}
			}
		}()
		h, err := d.Detect(dctx, f, rs)
		ch <- detectResult{h, err}
	}()
	select {
	case <-dctx.Done():
		return nil, SkipDeadline, false
	case r := <-ch:
		switch {
		case errors.Is(r.err, ErrDegraded):
			return r.hits, "", true
		case errors.Is(r.err, context.DeadlineExceeded), errors.Is(r.err, context.Canceled):
			return nil, SkipDeadline, false
		case r.err != nil:
			return nil, SkipParseError, false
		}
		return r.hits, "", false
	}
}

func sortedUnique(in []string) []string {
	out := []string{}
	if len(in) > 0 {
		out = append(out, in...)
		sort.Strings(out)
		out = slices.Compact(out)
	}
	return out
}

// applyBaseline marks findings against the baseline and, on request, rewrites
// it. After an update every kept finding is baselined by definition.
func applyBaseline(res *Result, opts Options, absRoot, rulesetVersion string) error {
	path := opts.BaselinePath
	if path == "" {
		path = filepath.Join(absRoot, BaselineFileName)
	}
	bl, err := ReadBaseline(path)
	if err != nil {
		return err
	}
	var entries []BaselineEntry
	for i := range res.Findings {
		f := &res.Findings[i]
		if f.Suppression != nil {
			continue
		}
		old, known := bl.entry(f.Fingerprint)
		entries = append(entries, BaselineEntry{Fingerprint: f.Fingerprint, RuleID: f.RuleID, Path: f.Path, Reason: old.Reason})
		if opts.UpdateBaseline || known {
			f.BaselineState = BaselineUnchanged
		}
	}
	if opts.UpdateBaseline {
		return WriteBaseline(path, rulesetVersion, entries)
	}
	return nil
}

func summarise(res *Result) {
	res.Summary.BySeverity = map[string]int{}
	for _, f := range res.Findings {
		switch {
		case f.Suppression != nil:
			res.Summary.Suppressed++
			continue
		case f.BaselineState == BaselineUnchanged:
			res.Summary.Baselined++
		default:
			res.Summary.New++
		}
		res.Summary.BySeverity[f.Severity]++
	}
}

// conditionHolds judges a condition rule. An algorithm the policy cannot
// classify fires nothing: it is recorded as a usage, never as a pass or a
// finding.
func conditionHolds(cond string, h Hit, p cryptopolicy.Profile, on time.Time) bool {
	if cond == "" {
		return true
	}
	if h.Algorithm == "" || h.Algorithm == "unknown" {
		return false
	}
	r := p.Evaluate(h.Algorithm, cryptopolicy.Parameters{Bits: h.KeyBits, Curve: h.Curve}, on)
	switch cond {
	case rules.ConditionBelowFloor:
		return r.Family != cryptopolicy.FamilyUnrecognised && r.BelowFloor
	case rules.ConditionQuantumVulnerable:
		return r.Quantum == cryptopolicy.Vulnerable
	}
	return false
}
