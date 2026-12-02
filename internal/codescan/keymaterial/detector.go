// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package keymaterial finds committed private keys, certificates and key
// containers. It reports type, size, encrypted flag, and the SPKI SHA-256 of
// the public key. Key bytes never leave sniff: an item holds descriptions
// only, and no error or log line is built from file content (D-346).
package keymaterial

import (
	"context"
	"errors"
	"fmt"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/rules"
)

// Rule ids (rules/keys.yaml).
const (
	ruleKeyCommitted = "KK0301"
	ruleContainer    = "KK0302"
	ruleBelowFloor   = "KK0303"
	ruleBrokenHash   = "KK0304"
	ruleQuantum      = "KK0305"
)

type detector struct{}

// New returns the key material detector.
func New() codescan.Detector { return detector{} }

func (detector) Name() string { return "keymaterial" }

// Accepts takes every file: Content is not yet read when Accepts runs, so
// the cheap content check happens in Detect.
func (detector) Accepts(*codescan.File) bool { return true }

// Detect never returns an error that carries file content.
func (detector) Detect(ctx context.Context, f *codescan.File, rs *rules.Set) (hits []codescan.Hit, err error) {
	defer func() {
		if recover() != nil {
			hits, err = nil, errors.New("keymaterial: internal error")
		}
	}()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, it := range sniff(f.Content, f.Language, f.Path) {
		hits = append(hits, hitsFor(it, f.Test)...)
	}
	return hits, nil
}

func hitsFor(it item, test bool) []codescan.Hit {
	desc := fmt.Sprintf("%s:%s:%d:%s", it.kind, it.algorithm, it.bits, it.spki)
	if it.kind == kindCertificate {
		desc += ":" + it.certSHA256
	}
	base := codescan.Hit{
		Line: it.line, Column: 1, Algorithm: it.algorithm, Curve: it.curve,
		KeyBits: it.bits, SPKISHA256: it.spki,
	}
	mk := func(rule string) codescan.Hit {
		h := base
		h.RuleID, h.Statement = rule, rule+":"+desc
		return h
	}
	low := func(h *codescan.Hit) {
		if test {
			h.Severity = "low"
		}
	}
	usage := &codescan.Usage{Kind: it.kind, Algorithm: it.algorithm, Curve: it.curve, KeyBits: it.bits,
		CertSHA256: it.certSHA256, NotAfter: it.notAfter}

	var out []codescan.Hit
	switch it.kind {
	case kindContainer:
		h := mk(ruleContainer)
		h.Algorithm, h.KeyBits, h.SPKISHA256 = "", 0, ""
		h.Statement = ruleContainer + ":container:" + it.format
		h.Usage = &codescan.Usage{Kind: kindPrivateKey}
		low(&h)
		return []codescan.Hit{h}
	case kindPrivateKey:
		h := mk(ruleKeyCommitted)
		h.Usage = usage
		low(&h)
		out = append(out, h)
	}
	known := it.algorithm != "unknown" && it.algorithm != ""
	if known && (it.bits > 0 || it.curve != "") {
		out = append(out, mk(ruleBelowFloor))
	}
	if known || it.kind == kindCertificate {
		q := mk(ruleQuantum)
		if it.kind == kindCertificate {
			q.Usage = usage
		}
		out = append(out, q)
	}
	if it.kind == kindCertificate && it.brokenSig != "" {
		b := mk(ruleBrokenHash)
		b.Algorithm, b.Curve, b.KeyBits = it.brokenSig, "", 0
		b.Statement = ruleBrokenHash + ":" + desc + ":" + it.brokenSig
		b.Usage = &codescan.Usage{Kind: kindCertificate, Algorithm: it.brokenSig,
			CertSHA256: it.certSHA256, NotAfter: it.notAfter}
		out = append(out, b)
	}
	return out
}
