// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"bytes"
	"encoding/xml"
	"strings"
)

// parseCsproj reads PackageReference items, with Version as an attribute or a
// child element. A $(Property) version resolves from the same file only.
func parseCsproj(b []byte) ([]Dep, error) {
	var doc struct {
		XMLName xml.Name `xml:"Project"`
		Groups  []struct {
			Entries []xmlProp `xml:",any"`
		} `xml:"PropertyGroup"`
		Items []struct {
			Refs []struct {
				Include      string `xml:"Include,attr"`
				Update       string `xml:"Update,attr"`
				VersionAttr  string `xml:"Version,attr"`
				VersionChild string `xml:"Version"`
			} `xml:"PackageReference"`
		} `xml:"ItemGroup"`
	}
	if err := xml.NewDecoder(bytes.NewReader(b)).Decode(&doc); err != nil {
		return nil, errMalformed
	}
	props := map[string]string{}
	for _, g := range doc.Groups {
		for _, p := range g.Entries {
			props[p.XMLName.Local] = strings.TrimSpace(p.Value)
		}
	}
	var out []Dep
	for _, ig := range doc.Items {
		for _, r := range ig.Refs {
			name := strings.TrimSpace(r.Include)
			if name == "" {
				name = strings.TrimSpace(r.Update)
			}
			v := strings.TrimSpace(r.VersionAttr)
			if v == "" {
				v = strings.TrimSpace(r.VersionChild)
			}
			if name != "" {
				out = append(out, Dep{Name: name, Version: resolve(v, "$(", ")", props), Line: 1})
			}
		}
	}
	return sortDeps(dedupe(out)), nil
}
