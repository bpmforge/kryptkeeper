// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"bytes"
	"strings"

	"golang.org/x/crypto/ssh"
)

// The edits of an authorized_keys file are computed in the hub and written
// back whole, so they are pure functions of the file's text. A line is a key
// line when ssh.ParseAuthorizedKey reads it; keys are matched by the parsed
// key blob, never by text, so options, comments and spacing do not matter.
// Comment lines, blank lines and lines that do not parse are kept as they are.

// akLine is one key line of an authorized_keys file.
type akLine struct {
	Index   int // position among the file's lines
	Raw     string
	Blob    []byte
	Options []string
	Comment string
}

func splitAK(content string) []string {
	if content == "" {
		return nil
	}
	return strings.Split(strings.TrimRight(content, "\n"), "\n")
}

func joinAK(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

// parseAKLine reads one line; ok is false for a comment, a blank or text that
// is not a key.
func parseAKLine(line string) (akLine, bool) {
	t := strings.TrimSpace(line)
	if t == "" || strings.HasPrefix(t, "#") {
		return akLine{}, false
	}
	pk, comment, opts, rest, err := ssh.ParseAuthorizedKey([]byte(t))
	if err != nil || len(bytes.TrimSpace(rest)) != 0 {
		return akLine{}, false
	}
	return akLine{Raw: line, Blob: pk.Marshal(), Options: opts, Comment: comment}, true
}

// findAKLines returns every line that carries the key, duplicates included.
func findAKLines(content string, blob []byte) []akLine {
	var out []akLine
	for i, l := range splitAK(content) {
		if k, ok := parseAKLine(l); ok && bytes.Equal(k.Blob, blob) {
			k.Index = i
			out = append(out, k)
		}
	}
	return out
}

// countAKKeys is the number of key lines in the file.
func countAKKeys(content string) int {
	n := 0
	for _, l := range splitAK(content) {
		if _, ok := parseAKLine(l); ok {
			n++
		}
	}
	return n
}

// akKeyLine renders a key as an authorized_keys line: options (as given by a
// copied line), the key, and a comment.
func akKeyLine(pk ssh.PublicKey, options []string, comment string) string {
	b := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pk)))
	if len(options) > 0 {
		b = strings.Join(options, ",") + " " + b
	}
	if comment != "" {
		b += " " + comment
	}
	return b
}

// addAK appends line unless the file already holds the same key. It adds the
// missing final newline of the file and changes no other line.
func addAK(content, line string) (string, bool) {
	k, ok := parseAKLine(line)
	if !ok {
		return content, false
	}
	if len(findAKLines(content, k.Blob)) > 0 {
		return content, false
	}
	return joinAK(append(splitAK(content), line)), true
}

// removeAK removes every line that carries the key, duplicates included, and
// returns how many it removed.
func removeAK(content string, blob []byte) (string, int) {
	var keep []string
	n := 0
	for _, l := range splitAK(content) {
		if k, ok := parseAKLine(l); ok && bytes.Equal(k.Blob, blob) {
			n++
			continue
		}
		keep = append(keep, l)
	}
	if n == 0 {
		return content, 0
	}
	return joinAK(keep), n
}

// removeMarkedAK removes the key lines whose comment is marker, except those of
// the key keep. It is the cleanup of a rotation's own leftovers.
func removeMarkedAK(content, marker string, keep []byte) (string, int) {
	var out []string
	n := 0
	for _, l := range splitAK(content) {
		if k, ok := parseAKLine(l); ok && k.Comment == marker && !bytes.Equal(k.Blob, keep) {
			n++
			continue
		}
		out = append(out, l)
	}
	if n == 0 {
		return content, 0
	}
	return joinAK(out), n
}

// safeAKWrite refuses an edit whose result does not hold the key the hub is
// logged in with (it would cut its own session off) or that would drop a key
// line other than the ones the edit named.
func safeAKWrite(before, after string, mustHold []byte, removed int) error {
	if len(findAKLines(after, mustHold)) == 0 {
		return ErrUnsafeEdit
	}
	if countAKKeys(before)-countAKKeys(after) > removed {
		return ErrUnsafeEdit
	}
	return nil
}
