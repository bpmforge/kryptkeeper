// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

// normalise collapses whitespace so reformatting a statement keeps its
// fingerprint.
func normalise(s string) string { return strings.Join(strings.Fields(s), " ") }

// fingerprint hashes rule, path, enclosing function and the normalised
// statement. The line number is deliberately absent: moving a block of code
// must not turn a known finding into a new one.
func fingerprint(ruleID, path, function, statement string) string {
	sum := sha256.Sum256([]byte(ruleID + "\x00" + path + "\x00" + function + "\x00" + normalise(statement)))
	return hex.EncodeToString(sum[:])[:32]
}

// disambiguate suffixes repeats of one fingerprint within a file (":2", ":3")
// so two identical statements stay two findings. Callers pass fingerprints in
// source order.
func disambiguate(fps []string) {
	seen := map[string]int{}
	for i, fp := range fps {
		seen[fp]++
		if n := seen[fp]; n > 1 {
			fps[i] = fmt.Sprintf("%s:%d", fp, n)
		}
	}
}
