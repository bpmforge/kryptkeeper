// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package codescan is the language-neutral core of the source-code crypto
// scanner (W42, D-344): it walks a tree safely, loads the repository config
// and the embedded rules, turns detector hits into judged, fingerprinted,
// suppressed and baselined findings, and decides the exit code.
//
// The scanner is offline and inert. It never executes anything from the
// repository (no build tool, package manager or git), and it opens no network
// connection; uploading is the caller's job and needs an explicit flag. It
// imports no hub package, which TestImportsAllowlist enforces, so the scanner
// binary stays small and static.
//
// Findings never carry source text, snippets or key bytes (D-346): a hit's
// statement text exists only to feed the fingerprint.
package codescan
