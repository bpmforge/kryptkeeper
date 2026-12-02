// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"bytes"
	"encoding/xml"
	"strings"
)

type xmlProp struct {
	XMLName xml.Name
	Value   string `xml:",chardata"`
}

type pomDep struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
}

// parsePom reads dependencies and dependencyManagement. A ${property} version
// resolves from the same file's <properties> only, else the version is "".
func parsePom(b []byte) ([]Dep, error) {
	var doc struct {
		XMLName xml.Name `xml:"project"`
		Props   struct {
			Entries []xmlProp `xml:",any"`
		} `xml:"properties"`
		Deps    []pomDep `xml:"dependencies>dependency"`
		Managed []pomDep `xml:"dependencyManagement>dependencies>dependency"`
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	if err := d.Decode(&doc); err != nil {
		return nil, errMalformed
	}
	props := map[string]string{}
	for _, p := range doc.Props.Entries {
		props[p.XMLName.Local] = strings.TrimSpace(p.Value)
	}
	var out []Dep
	for _, x := range append(doc.Deps, doc.Managed...) {
		g, a := strings.TrimSpace(x.GroupID), strings.TrimSpace(x.ArtifactID)
		if g == "" || a == "" {
			continue
		}
		out = append(out, Dep{Name: g + ":" + a, Version: resolve(strings.TrimSpace(x.Version), "${", "}", props), Line: 1})
	}
	return sortDeps(dedupe(out)), nil
}

// resolve substitutes a value that is exactly one property reference.
func resolve(v, open, closer string, props map[string]string) string {
	if !strings.Contains(v, open) {
		return v
	}
	if s, ok := strings.CutPrefix(v, open); ok {
		if p, ok := strings.CutSuffix(s, closer); ok {
			if r, ok := props[p]; ok && !strings.Contains(r, open) {
				return r
			}
		}
	}
	return ""
}
