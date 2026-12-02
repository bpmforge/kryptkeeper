// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"strings"

	"kryptkeeper/internal/codescan/config"
	"kryptkeeper/internal/codescan/rules"
)

const (
	ruleWrapperBypass = "KK0503"
	codeHomemade      = "code.homemade_crypto"
)

// WithinPackage reports whether pkg is prefix or lies under it. The match is
// by whole segment, so "example.com/kit" does not contain "example.com/kit2".
// Go and JavaScript paths split on "/", the other languages on ".".
func WithinPackage(pkg, prefix string) bool {
	if prefix == "" || pkg == "" {
		return false
	}
	if pkg == prefix {
		return true
	}
	rest, ok := strings.CutPrefix(pkg, prefix)
	return ok && (rest[0] == '/' || rest[0] == '.')
}

// wrapperPrefixes lists the package prefixes configured for a language. A
// JavaScript wrapper covers TypeScript files and the other way round.
func wrapperPrefixes(cfg *config.Config, lang string) []string {
	var out []string
	for _, w := range cfg.Wrappers {
		for l, p := range w {
			if p != "" && (l == lang || jsFamily(l) && jsFamily(lang)) {
				out = append(out, p)
			}
		}
	}
	return out
}

func jsFamily(l string) bool { return l == "javascript" || l == "typescript" }

// describe asks the detectors that can for the file's package and wrapper
// calls. A panicking detector is treated as one that learned nothing.
func describe(dets []Detector, f *File, prefixes []string) (info FileInfo) {
	for _, d := range dets {
		ds, ok := d.(Describer)
		if !ok {
			continue
		}
		got := describeOne(ds, f, prefixes)
		if info.Package == "" {
			info.Package = got.Package
		}
		info.Imports = append(info.Imports, got.Imports...)
		info.WrapperCalls = append(info.WrapperCalls, got.WrapperCalls...)
	}
	return info
}

func describeOne(d Describer, f *File, prefixes []string) (info FileInfo) {
	defer func() {
		if recover() != nil {
			info = FileInfo{}
		}
	}()
	return d.Describe(f, prefixes)
}

// insideWrapper reports whether the file's package is under a wrapper prefix.
func insideWrapper(pkg string, prefixes []string) bool {
	for _, p := range prefixes {
		if WithinPackage(pkg, p) {
			return true
		}
	}
	return false
}

// bypassHits raises one KK0503 per call site that used a standard crypto
// primitive directly. The rule has no patterns: the engine synthesises the
// hit from what the language detector reported.
func bypassHits(hits []Hit, rs *rules.Set) []Hit {
	if _, ok := rs.ByID(ruleWrapperBypass); !ok {
		return nil
	}
	var out []Hit
	for _, h := range hits {
		if h.Usage == nil || h.Usage.Kind != "api_call" || h.Usage.ViaWrapper || h.Algorithm == "" {
			continue
		}
		out = append(out, Hit{
			RuleID: ruleWrapperBypass, Line: h.Line, Column: h.Column, Function: h.Function,
			Statement: h.Statement, Algorithm: h.Algorithm, Mode: h.Mode, Curve: h.Curve, KeyBits: h.KeyBits,
		})
	}
	return out
}

// wrapperUsages turns the calls that go through a wrapper into CBOM inventory
// entries: compliant use, raising nothing.
func wrapperUsages(calls []WrapperCall, prefixes []string, rel, lang string) []Usage {
	var out []Usage
	for _, c := range calls {
		lib := ""
		for _, p := range prefixes {
			if WithinPackage(c.Path, p) {
				lib = p
				break
			}
		}
		if lib == "" {
			continue
		}
		out = append(out, Usage{Kind: "api_call", Path: rel, Line: c.Line, Language: lang, Library: lib, ViaWrapper: true})
	}
	return out
}

// strictest returns the higher of two severities; an unknown one loses.
func strictest(a, b string) string {
	if rules.SeverityRank(b) > rules.SeverityRank(a) {
		return b
	}
	return a
}
