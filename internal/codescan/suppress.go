// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"bytes"
	"regexp"
	"strings"
)

const ignoreMarker = "kryptkeeper:ignore"

// commentMarkers introduce a comment in the languages the scanner reads.
var commentMarkers = []string{"//", "#", "/*", "--", ";", "'"}

var reasonRe = regexp.MustCompile(`reason="([^"]*)"`)

// markerIDRe is one entry of a marker's id list: a rule id or a finding code.
var markerIDRe = regexp.MustCompile(`^(KK[0-9]{4}|[a-z][a-z0-9_]*(\.[a-z0-9_]+)+)$`)

// marker is one `kryptkeeper:ignore` comment.
type marker struct {
	Line   int
	IDs    []string // rule ids or finding codes
	Reason string   // trimmed; "" means the marker is invalid
	Text   string   // the line, for the fingerprint of the KK0000 it may raise
}

// parseMarkers finds every suppression comment. A marker must follow a
// comment introducer on its line, so a string literal that merely mentions
// the word does not count.
func parseMarkers(content []byte) []marker {
	if !bytes.Contains(content, []byte(ignoreMarker)) {
		return nil
	}
	var out []marker
	for i, line := range strings.Split(string(content), "\n") {
		idx := strings.Index(line, ignoreMarker)
		if idx < 0 || !hasCommentMarker(line[:idx]) {
			continue
		}
		rest := line[idx+len(ignoreMarker):]
		// Prose that quotes the marker (`kryptkeeper:ignore`, a doc
		// comment) is not a suppression: a real one ends there or goes on
		// after a space.
		if rest != "" && rest[0] != ' ' && rest[0] != '\t' && rest[0] != '\r' {
			continue
		}
		m := marker{Line: i + 1, Text: line}
		if f := strings.Fields(rest); len(f) > 0 && !strings.HasPrefix(f[0], "reason=") {
			for _, id := range strings.Split(f[0], ",") {
				if id = strings.TrimSpace(id); id != "" {
					m.IDs = append(m.IDs, id)
				}
			}
			// A word that is not an id ("a kryptkeeper:ignore with a
			// reason") is prose after something the loose introducer check
			// took for a comment, such as a quote in guidance text.
			if !allIDs(m.IDs) {
				continue
			}
		}
		if sm := reasonRe.FindStringSubmatch(rest); sm != nil {
			m.Reason = strings.TrimSpace(sm[1])
		}
		out = append(out, m)
	}
	return out
}

func allIDs(ids []string) bool {
	for _, id := range ids {
		if !markerIDRe.MatchString(id) {
			return false
		}
	}
	return true
}

func hasCommentMarker(prefix string) bool {
	for _, c := range commentMarkers {
		if strings.Contains(prefix, c) {
			return true
		}
	}
	return false
}

// covers reports whether a valid marker applies to a hit: same line or the
// line directly above, naming the rule's code or id.
func (m marker) covers(line int, ruleID, code string) bool {
	if m.Reason == "" || (line != m.Line && line != m.Line+1) {
		return false
	}
	for _, id := range m.IDs {
		if id == ruleID || id == code {
			return true
		}
	}
	return false
}
