// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codescan

import (
	"io"
	"sort"
	"strconv"
	"time"

	"kryptkeeper/internal/cbom"
)

// CBOMMeta names the scanned repository in the CBOM.
type CBOMMeta struct {
	Name   string
	Commit string
	// Time and Serial are test seams; zero values mean now and a fresh UUID.
	Time   time.Time
	Serial string
}

// BuildCBOM maps the scan's usages (not only findings: compliant use belongs
// in an inventory) onto a CycloneDX 1.6 document. Usage has no field for key
// bytes, so none can reach the output.
func BuildCBOM(res *Result, meta CBOMMeta) cbom.Document {
	var us []cbom.Usage
	var wrapped []Usage
	if res != nil {
		us = make([]cbom.Usage, 0, len(res.Usages))
		for _, u := range res.Usages {
			if u.ViaWrapper {
				wrapped = append(wrapped, u)
				continue
			}
			us = append(us, cbom.Usage{
				Kind: u.Kind, Algorithm: u.Algorithm, Mode: u.Mode, Curve: u.Curve,
				Library: u.Library, Version: u.Version, Ecosystem: u.Ecosystem,
				CertSHA256: u.CertSHA256, NotAfter: u.NotAfter, KeyBits: u.KeyBits,
				Occ: cbom.Occurrence{Path: u.Path, Line: u.Line},
			})
		}
	}
	doc := cbom.FromUsages(cbom.RepoMeta{Name: meta.Name, Commit: meta.Commit, Time: meta.Time, Serial: meta.Serial}, us)
	addWrapperComponents(&doc, wrapped)
	return doc
}

// addWrapperComponents counts calls through a wrapper. Such a call names no
// algorithm (the wrapper hides it), so cbom.FromUsages would drop it; each
// wrapper becomes a library component carrying kryptkeeper:via_wrapper and the
// places that call it.
func addWrapperComponents(doc *cbom.Document, wrapped []Usage) {
	if len(wrapped) == 0 {
		return
	}
	byRef := map[string]*cbom.Component{}
	seen := map[string]bool{}
	for _, u := range wrapped {
		ref := "wrapper:" + u.Library
		c, ok := byRef[ref]
		if !ok {
			c = &cbom.Component{Type: "library", BOMRef: ref, Name: u.Library, Evidence: &cbom.Evidence{},
				Properties: []cbom.Property{{Name: "kryptkeeper:via_wrapper", Value: "true"}}}
			byRef[ref] = c
		}
		k := ref + "\x00" + u.Path + "\x00" + strconv.Itoa(u.Line)
		if !seen[k] {
			seen[k] = true
			c.Evidence.Occurrences = append(c.Evidence.Occurrences, cbom.EvidenceOccurrence{Location: u.Path, Line: u.Line})
		}
	}
	for _, c := range byRef {
		sort.Slice(c.Evidence.Occurrences, func(i, j int) bool {
			a, b := c.Evidence.Occurrences[i], c.Evidence.Occurrences[j]
			return a.Location < b.Location || (a.Location == b.Location && a.Line < b.Line)
		})
		doc.Components = append(doc.Components, *c)
	}
	sort.Slice(doc.Components, func(i, j int) bool { return doc.Components[i].BOMRef < doc.Components[j].BOMRef })
}

// WriteCBOM writes the repository CBOM for res to w.
func WriteCBOM(w io.Writer, res *Result, meta CBOMMeta) error {
	return cbom.Write(w, BuildCBOM(res, meta))
}
