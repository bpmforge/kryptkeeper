// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package report

import (
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

// TextOptions configure WriteText.
type TextOptions struct {
	// Verbose also lists baselined and suppressed findings.
	Verbose bool
	// Color adds ANSI colour; off by default so CI logs stay clean.
	Color bool
	// ExitCode is the code the process will return (codescan.Exit*); it
	// selects the final line.
	ExitCode int
}

var sevColor = map[string]string{"critical": "31;1", "high": "31", "medium": "33", "low": "36", "info": "2"}

// WriteText writes a summary for CI logs.
func WriteText(w io.Writer, res *codescan.Result, o TextOptions) error {
	var b strings.Builder
	s := res.Summary
	fmt.Fprintf(&b, "kryptkeeper-scan %s  rules %s  profile %s\n", res.ScannerVersion, res.RulesetVersion, res.Profile)
	fmt.Fprintf(&b, "scanned %s files, skipped %d%s, partial: %s\n", thousands(s.FilesScanned), len(s.Skipped), skipDetail(s.Skipped), yesNo(s.Partial))
	fmt.Fprintf(&b, "new findings: %s   baselined: %d   suppressed: %d\n", newBySeverity(res), s.Baselined, s.Suppressed)

	var shown []codescan.Finding
	for _, f := range res.Findings {
		if o.Verbose || (f.Suppression == nil && f.BaselineState == codescan.BaselineNew) {
			shown = append(shown, f)
		}
	}
	sort.SliceStable(shown, func(i, j int) bool {
		a, c := shown[i], shown[j]
		if ra, rc := rules.SeverityRank(a.Severity), rules.SeverityRank(c.Severity); ra != rc {
			return ra > rc
		}
		if a.Path != c.Path {
			return a.Path < c.Path
		}
		return a.Line < c.Line
	})
	codeW := 0
	for _, f := range shown {
		codeW = max(codeW, len(f.Code))
	}
	for _, f := range shown {
		sev := fmt.Sprintf("%-8s", strings.ToUpper(f.Severity))
		if c, ok := sevColor[f.Severity]; ok && o.Color {
			sev = "\x1b[" + c + "m" + sev + "\x1b[0m"
		}
		loc := f.Path + ":" + strconv.Itoa(f.Line)
		if f.Function != "" {
			loc += " (" + f.Function + ")"
		}
		fmt.Fprintf(&b, "%s %s %-*s  %s", sev, f.RuleID, codeW, f.Code, loc)
		if d := detail(f); d != "" {
			b.WriteString("  " + d)
		}
		switch {
		case f.Suppression != nil:
			b.WriteString("  [suppressed: " + f.Suppression.Reason + "]")
		case f.BaselineState == codescan.BaselineUnchanged:
			b.WriteString("  [baselined]")
		}
		b.WriteByte('\n')
	}
	switch o.ExitCode {
	case codescan.ExitOK:
		b.WriteString("exit 0: no new findings at or above the fail threshold\n")
	case codescan.ExitFindings:
		b.WriteString("exit 1: new findings at or above the fail threshold\n")
	default:
		b.WriteString("exit 2: the scan failed or was partial\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func detail(f codescan.Finding) string {
	var parts []string
	if f.Algorithm != "" {
		parts = append(parts, f.Algorithm)
	}
	if f.KeyBits > 0 {
		parts = append(parts, strconv.Itoa(f.KeyBits))
	}
	if f.Curve != "" {
		parts = append(parts, f.Curve)
	}
	return strings.Join(parts, " ")
}

func newBySeverity(res *codescan.Result) string {
	n := map[string]int{}
	for _, f := range res.Findings {
		if f.Suppression == nil && f.BaselineState == codescan.BaselineNew {
			n[f.Severity]++
		}
	}
	var parts []string
	for i := len(rules.Severities) - 1; i >= 0; i-- {
		if c := n[rules.Severities[i]]; c > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", c, rules.Severities[i]))
		}
	}
	if len(parts) == 0 {
		return "none"
	}
	return strings.Join(parts, ", ")
}

func skipDetail(sk []codescan.Skipped) string {
	if len(sk) == 0 {
		return ""
	}
	n := map[string]int{}
	for _, s := range sk {
		n[s.Reason]++
	}
	reasons := make([]string, 0, len(n))
	for r := range n {
		reasons = append(reasons, r)
	}
	sort.Strings(reasons)
	parts := make([]string, len(reasons))
	for i, r := range reasons {
		parts[i] = fmt.Sprintf("%d %s", n[r], strings.ReplaceAll(r, "_", " "))
	}
	return " (" + strings.Join(parts, ", ") + ")"
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func thousands(n int) string {
	s := strconv.Itoa(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
