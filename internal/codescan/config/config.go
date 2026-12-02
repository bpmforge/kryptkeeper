// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package config loads .kryptkeeper-scan.yaml (D-347). Unknown keys are
// rejected so a misspelt option never silently does nothing.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"gopkg.in/yaml.v3"

	"kryptkeeper/internal/codescan/rules"
	"kryptkeeper/internal/cryptopolicy"
)

// FileName is the repository config file at the scan root.
const FileName = ".kryptkeeper-scan.yaml"

// maxBytes bounds the config read; a config larger than this is a mistake.
const maxBytes = 1 << 20

// DefaultTests are the paths treated as test code.
var DefaultTests = []string{"**/*_test.go", "**/testdata/**", "**/test/**", "**/__tests__/**"}

// Config is the parsed repository config. Every key is optional.
type Config struct {
	Profile string `yaml:"profile"`
	FailOn  string `yaml:"fail_on"`
	Paths   struct {
		Exclude []string `yaml:"exclude"`
		Tests   []string `yaml:"tests"`
	} `yaml:"paths"`
	// Wrappers are single-key maps of language to package prefix.
	Wrappers []map[string]string `yaml:"wrappers"`
	Rules    struct {
		Disable  []string          `yaml:"disable"`
		Severity map[string]string `yaml:"severity"`
	} `yaml:"rules"`
}

// Default returns the config used when the file is absent.
func Default() *Config {
	c := &Config{Profile: cryptopolicy.ProfileNIST2030}
	c.Paths.Tests = append([]string(nil), DefaultTests...)
	return c
}

// Load reads FileName through root. A missing file yields the defaults.
func Load(root *os.Root) (*Config, error) {
	f, err := root.Open(FileName)
	if errors.Is(err, fs.ErrNotExist) {
		return Default(), nil
	}
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if len(b) > maxBytes {
		return nil, fmt.Errorf("config: %s is larger than %d bytes", FileName, maxBytes)
	}
	return Parse(b)
}

// Parse decodes and validates config text.
func Parse(b []byte) (*Config, error) {
	c := Default()
	c.Paths.Tests = nil
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(c); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("config: %w", err)
	}
	if c.Paths.Tests == nil {
		c.Paths.Tests = append([]string(nil), DefaultTests...)
	}
	if _, ok := cryptopolicy.ProfileByName(c.Profile); !ok {
		return nil, fmt.Errorf("config: unknown profile %q", c.Profile)
	}
	if c.Profile == "" {
		c.Profile = cryptopolicy.ProfileNIST2030
	}
	if c.FailOn != "" && c.FailOn != "none" && rules.SeverityRank(c.FailOn) < 0 {
		return nil, fmt.Errorf("config: unknown fail_on %q", c.FailOn)
	}
	for code, sev := range c.Rules.Severity {
		if rules.SeverityRank(sev) < 0 {
			return nil, fmt.Errorf("config: rules.severity[%s]: unknown severity %q", code, sev)
		}
	}
	for i, w := range c.Wrappers {
		if len(w) != 1 {
			return nil, fmt.Errorf("config: wrappers[%d] must have exactly one language key", i)
		}
	}
	return c, nil
}
