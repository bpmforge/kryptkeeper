// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package sarif

// GitHub code scanning upload limits, read 2026-12-01 from
// https://docs.github.com/en/code-security/code-scanning/integrating-with-code-scanning/sarif-support-for-code-scanning
// ("Maximum values" table). GitHub accepts more than it displays: a run over
// 25,000 results is rejected and only the top 5,000 by severity are shown, so
// the cap here is the displayed number; a result's locations are cut to 100
// and a rule's tags to 10. Re-read the page when bumping these.
const (
	// MaxGzipBytes is the largest gzip-compressed SARIF file GitHub accepts.
	MaxGzipBytes = 10 << 20
	// MaxResultsPerRun is the number of results GitHub displays; we keep the
	// highest severities.
	MaxResultsPerRun = 5000
	// MaxRulesPerRun is the hard per-run rule limit.
	MaxRulesPerRun = 25000
	// MaxLocationsPerResult is the number of locations GitHub keeps.
	MaxLocationsPerResult = 100
	// MaxTagsPerRule is the number of rule tags GitHub keeps.
	MaxTagsPerRule = 10
)
