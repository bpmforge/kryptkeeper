// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import "kryptkeeper/internal/codescan/rules"

// Exit codes (design: Shape).
const (
	ExitOK       = 0
	ExitFindings = 1
	ExitError    = 2
)

// quantumCode never fails a run: it is the migration denominator (D-347).
const quantumCode = "code.quantum_vulnerable"

// failThreshold resolves the fail-on word: option, then config, then high.
func failThreshold(o Options) string {
	if o.FailOn != "" {
		return o.FailOn
	}
	if o.Config != nil && o.Config.FailOn != "" {
		return o.Config.FailOn
	}
	return "high"
}

// ExitCode decides the process exit code. A nil result means Run failed.
// A partial scan is an error unless allowed, because an unknown is never a
// pass.
func ExitCode(res *Result, o Options) int {
	if res == nil || (res.Summary.Partial && !o.AllowPartial) {
		return ExitError
	}
	th := failThreshold(o)
	if th == "none" {
		return ExitOK
	}
	min := rules.SeverityRank(th)
	if min < 0 {
		return ExitError
	}
	for _, f := range res.Findings {
		if f.Suppression != nil || f.BaselineState != BaselineNew || f.Code == quantumCode {
			continue
		}
		if rules.SeverityRank(f.Severity) >= min {
			return ExitFindings
		}
	}
	return ExitOK
}
