// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"errors"
	"regexp"
	"slices"
	"strings"
)

// Methods the collector uses. LIST is Vault's own verb for listing; a policy
// grants it as the "list" capability.
const (
	methodGet  = "GET"
	methodList = "LIST"
	methodPost = "POST"
)

var errNotAllowed = errors.New("refused: the request is not on the collector's read-only list")

var (
	// A KV path segment. The set is deliberately narrower than what Vault
	// accepts: a name outside it is reported as unreadable rather than
	// forwarded, and "-----" keeps a name from looking like a PEM marker to the
	// store's own check.
	segmentRe = regexp.MustCompile(`^[A-Za-z0-9._@:+=,~ -]{1,128}$`)
	// Vault's own pattern for a transit key name.
	transitNameRe = regexp.MustCompile(`^\w([\w.-]{0,126}\w)?$`)
)

func okSegment(s string) bool {
	return segmentRe.MatchString(s) && s != "." && s != ".." && !strings.Contains(s, "-----")
}

func okSegments(p string) bool {
	if p == "" {
		return false
	}
	for seg := range strings.SplitSeq(p, "/") {
		if !okSegment(seg) {
			return false
		}
	}
	return true
}

// allowlist is the one place that decides whether a request may leave the
// process. Everything is matched by position (mount, then the fixed word), so
// a KV data/ path, transit export, backup, encrypt or decrypt can never match
// however a mount or a name is spelled. Paths are unescaped and carry no
// leading slash or /v1/.
type allowlist struct {
	kv, transit []string
}

var staticGets = []string{"sys/seal-status", "sys/key-status", "sys/rotate/config", "sys/audit", "sys/mounts"}

const approleLogin = "auth/approle/login"

func (a allowlist) check(method, path string) error {
	if path == "" || strings.HasPrefix(path, "/") || strings.ContainsAny(path, "?#%\\\x00") || strings.Contains(path, "//") ||
		strings.ContainsFunc(path, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
		return errNotAllowed
	}
	switch method {
	case methodPost:
		if path == approleLogin {
			return nil
		}
	case methodGet:
		if slices.Contains(staticGets, path) {
			return nil
		}
		if a.kvRead(method, path) || a.transitRead(method, path) {
			return nil
		}
	case methodList:
		if a.kvRead(method, path) || a.transitRead(method, path) {
			return nil
		}
	}
	return errNotAllowed
}

func (a allowlist) kvRead(method, path string) bool {
	for _, m := range a.kv {
		if !safeMount(m) {
			continue
		}
		rest, ok := strings.CutPrefix(path, m+"/metadata/")
		if !ok {
			continue
		}
		if method == methodList {
			if rest == "" || strings.HasSuffix(rest, "/") && okSegments(strings.TrimSuffix(rest, "/")) {
				return true
			}
			continue
		}
		if okSegments(rest) {
			return true
		}
	}
	return false
}

func (a allowlist) transitRead(method, path string) bool {
	for _, m := range a.transit {
		if !safeMount(m) {
			continue
		}
		if method == methodList && path == m+"/keys" {
			return true
		}
		if name, ok := strings.CutPrefix(path, m+"/keys/"); ok && method == methodGet && transitNameRe.MatchString(name) {
			return true
		}
	}
	return false
}

// operationWords are the path words of KV and transit operations. Vault routes
// a request to the longest matching mount, so a "mount" such as
// transit/export/encryption-key would turn <mount>/metadata/x into a transit
// export of a key named metadata. A mount containing one of these words as a
// segment is never used, whether the source named it or sys/mounts returned it.
var operationWords = []string{"export", "backup", "restore", "encrypt", "decrypt", "rewrap", "datakey", "sign", "verify",
	"hmac", "random", "hash", "data", "keys", "metadata", "destroy", "delete", "undelete", "config", "rotate", "trim", "cache-config"}

func safeMount(m string) bool {
	if !okSegments(m) {
		return false
	}
	for seg := range strings.SplitSeq(m, "/") {
		if slices.Contains(operationWords, seg) {
			return false
		}
	}
	return true
}
