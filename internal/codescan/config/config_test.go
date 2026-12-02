// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package config

import (
	"os"
	"strings"
	"testing"
)

func TestDefaults(t *testing.T) {
	c, err := Parse(nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile != "nist-2030" || len(c.Paths.Tests) != len(DefaultTests) || c.FailOn != "" {
		t.Errorf("defaults: %+v", c)
	}
}

func TestParseFull(t *testing.T) {
	c, err := Parse([]byte(`
profile: cnsa-2.0
fail_on: medium
paths:
  exclude: ["vendor/**"]
  tests: ["**/t/**"]
wrappers:
  - go: example.com/cryptokit
rules:
  disable: [KK0042]
  severity: { code.broken_hash: low }
`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Profile != "cnsa-2.0" || c.FailOn != "medium" || c.Paths.Exclude[0] != "vendor/**" || c.Paths.Tests[0] != "**/t/**" ||
		c.Wrappers[0]["go"] != "example.com/cryptokit" || c.Rules.Disable[0] != "KK0042" || c.Rules.Severity["code.broken_hash"] != "low" {
		t.Errorf("parsed: %+v", c)
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"unknown key":      "bogus_key: 1\n",
		"nested unknown":   "paths:\n  excludes: [a]\n",
		"bad profile":      "profile: nope\n",
		"bad fail_on":      "fail_on: severe\n",
		"bad severity":     "rules:\n  severity: {code.x: huge}\n",
		"wrapper two keys": "wrappers:\n  - {go: a, java: b}\n",
		"not yaml map":     "- a\n",
	}
	for name, in := range cases {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	_, err := Parse([]byte("bogus_key: 1\n"))
	if err == nil || !strings.Contains(err.Error(), "bogus_key") {
		t.Errorf("error should name the key: %v", err)
	}
}

func TestLoadThroughRoot(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	c, err := Load(root)
	if err != nil || c.Profile != "nist-2030" {
		t.Fatalf("missing file should give defaults: %v %+v", err, c)
	}
	if err := os.WriteFile(dir+"/"+FileName, []byte("fail_on: none\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c, err = Load(root); err != nil || c.FailOn != "none" {
		t.Fatalf("load: %v %+v", err, c)
	}
	if err := os.WriteFile(dir+"/"+FileName, []byte("zzz: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err = Load(root); err == nil {
		t.Error("unknown key in file accepted")
	}
}

func FuzzConfig(f *testing.F) {
	for _, s := range []string{"profile: nist-2030", "paths: {exclude: [a]}", "{", "a: &x [*x]", "wrappers: [{}]", ""} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = Parse(b) })
}
