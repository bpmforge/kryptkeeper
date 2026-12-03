// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package catalogue is the list of cryptographic libraries the dependency
// scanner recognises, each with its purpose, maintenance status and
// post-quantum path, and a source link for the facts (W42-06, D-349).
package catalogue

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

//go:embed libraries.yaml
var embedded []byte

// Status words.
const (
	StatusMaintained   = "maintained"
	StatusDeprecated   = "deprecated"
	StatusUnmaintained = "unmaintained"
)

// PQC words.
const (
	PQCNone      = "none"
	PQCAvailable = "available"
	PQCPlanned   = "planned"
)

var (
	purposes = map[string]bool{"cipher": true, "hash": true, "mac": true, "kdf": true, "signature": true,
		"key_exchange": true, "tls": true, "random": true, "pki": true}
	statuses   = map[string]bool{StatusMaintained: true, StatusDeprecated: true, StatusUnmaintained: true}
	pqcs       = map[string]bool{PQCNone: true, PQCAvailable: true, PQCPlanned: true}
	ecosystems = map[string]bool{"go": true, "npm": true, "pypi": true, "maven": true, "nuget": true, "cargo": true}
	pypiSep    = regexp.MustCompile(`[-_.]+`)
)

// Entry is one library.
type Entry struct {
	Ecosystem   string   `yaml:"ecosystem"`
	Name        string   `yaml:"name"`
	Purpose     []string `yaml:"purpose"`
	Status      string   `yaml:"status"`
	PQC         string   `yaml:"pqc"`
	Note        string   `yaml:"note"`
	Replacement string   `yaml:"replacement"`
	// Imports are the names source code imports the library by, where they
	// differ from the package name (pycryptodome is imported as Crypto, a
	// Maven artifact as its Java package). Empty means the package name.
	Imports []string `yaml:"imports"`
	Source  string   `yaml:"source"`
}

// HasPurpose reports whether the library is used for p.
func (e *Entry) HasPurpose(p string) bool {
	for _, x := range e.Purpose {
		if x == p {
			return true
		}
	}
	return false
}

// ImportNames returns what code imports the library as, "" entries never. Maven
// and Cargo names are not import names, so without an explicit imports list
// they have none and the dependency can never be tied to a call.
func (e *Entry) ImportNames() []string {
	if len(e.Imports) > 0 {
		return e.Imports
	}
	switch e.Ecosystem {
	case "go", "npm", "nuget":
		return []string{e.Name}
	case "pypi":
		return []string{strings.ReplaceAll(normalise("pypi", e.Name), "-", "_")}
	}
	return nil
}

// WithReplacement appends the replacement to a finding message, for an entry
// that has one. The text is the catalogue's, never the repository's.
func (e *Entry) WithReplacement(message string) string {
	if e.Replacement == "" {
		return message
	}
	return message + " Replacement: " + e.Replacement + "."
}

// Catalogue is a validated, indexed library list.
type Catalogue struct {
	Version   string  `yaml:"catalogue_version"`
	Libraries []Entry `yaml:"libraries"`
	idx       map[string]*Entry
}

// Load reads the embedded catalogue.
func Load() (*Catalogue, error) { return Parse(embedded) }

// Parse reads and validates a catalogue. An unknown key is an error so a typo
// never silently drops a fact.
func Parse(b []byte) (*Catalogue, error) {
	var c Catalogue
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("catalogue: %w", err)
	}
	if c.Version == "" {
		return nil, errors.New("catalogue: missing catalogue_version")
	}
	c.idx = make(map[string]*Entry, len(c.Libraries))
	for i := range c.Libraries {
		e := &c.Libraries[i]
		if err := e.validate(); err != nil {
			return nil, fmt.Errorf("catalogue: %s %s: %w", e.Ecosystem, e.Name, err)
		}
		k := key(e.Ecosystem, e.Name)
		if _, dup := c.idx[k]; dup {
			return nil, fmt.Errorf("catalogue: duplicate entry %s %s", e.Ecosystem, e.Name)
		}
		c.idx[k] = e
	}
	return &c, nil
}

func (e *Entry) validate() error {
	switch {
	case !ecosystems[e.Ecosystem]:
		return fmt.Errorf("unknown ecosystem %q", e.Ecosystem)
	case strings.TrimSpace(e.Name) == "":
		return errors.New("empty name")
	case len(e.Purpose) == 0:
		return errors.New("no purpose")
	case !statuses[e.Status]:
		return fmt.Errorf("unknown status %q", e.Status)
	case !pqcs[e.PQC]:
		return fmt.Errorf("unknown pqc %q", e.PQC)
	case strings.TrimSpace(e.Note) == "":
		return errors.New("empty note")
	case e.Status != StatusMaintained && e.Replacement == "":
		return errors.New("a deprecated or unmaintained library needs a replacement")
	}
	for _, i := range e.Imports {
		if strings.TrimSpace(i) == "" {
			return errors.New("empty import name")
		}
	}
	for _, p := range e.Purpose {
		if !purposes[p] {
			return fmt.Errorf("unknown purpose %q", p)
		}
	}
	u, err := url.Parse(e.Source)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("source %q is not an https URL", e.Source)
	}
	return nil
}

// normalise folds a package name to the form its registry compares on.
func normalise(ecosystem, name string) string {
	switch ecosystem {
	case "pypi":
		return pypiSep.ReplaceAllString(strings.ToLower(name), "-")
	case "go":
		return name
	case "cargo":
		return strings.ReplaceAll(strings.ToLower(name), "_", "-")
	}
	return strings.ToLower(name)
}

func key(ecosystem, name string) string { return ecosystem + "\x00" + normalise(ecosystem, name) }

// Lookup finds a library. Names compare the way the registry does (PyPI
// folds case and -_.; NuGet, npm and Maven fold case).
func (c *Catalogue) Lookup(ecosystem, name string) (*Entry, bool) {
	e, ok := c.idx[key(ecosystem, name)]
	return e, ok
}
