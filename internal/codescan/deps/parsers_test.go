// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package deps

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func d(n, v string, l int) Dep { return Dep{Name: n, Version: v, Line: l} }

func TestParsers(t *testing.T) {
	cases := []struct {
		file  string
		parse func([]byte) ([]Dep, error)
		want  []Dep
	}{
		{"gomod/go.mod", parseGoMod, []Dep{d("example.test/other", "v1.0.0", 9), d("github.com/cloudflare/circl", "v1.6.5", 8), d("golang.org/x/crypto", "v0.59.0", 5)}},
		{"packagelock/v3.json", parsePackageLock, []Dep{d("@noble/curves", "2.4.0", 1), d("crypto-js", "4.2.0", 1)}},
		{"packagelock/v1.json", parsePackageLock, []Dep{d("elliptic", "6.6.1", 1), d("node-forge", "1.4.4", 1)}},
		{"pnpm/v6.yaml", parsePnpmLock, []Dep{d("@noble/curves", "2.4.0", 1), d("crypto-js", "4.2.0", 1)}},
		{"pnpm/v9.yaml", parsePnpmLock, []Dep{d("@noble/curves", "2.4.0", 1), d("crypto-js", "4.2.0", 1)}},
		{"pnpm/v5.yaml", parsePnpmLock, []Dep{d("@noble/curves", "2.4.0", 1), d("crypto-js", "4.2.0", 1)}},
		{"yarn/v1.lock", parseYarnLock, []Dep{d("@noble/curves", "2.4.0", 4), d("crypto-js", "4.2.0", 8)}},
		{"yarn/berry.lock", parseYarnLock, []Dep{d("@noble/curves", "2.4.0", 1), d("crypto-js", "4.2.0", 1)}},
		{"requirements/requirements.txt", parseRequirements, []Dep{d("PyCryptodome", "3.20", 3), d("bcrypt", "4.1.2", 10), d("cryptography", "42.0", 4), d("flask", "", 12), d("pycrypto", "2.6.1", 2)}},
		{"poetry/poetry.lock", parsePoetryLock, []Dep{d("cryptography", "42.0.5", 10), d("pycryptodome", "3.20.0", 2)}},
		{"pipfile/Pipfile.lock", parsePipfileLock, []Dep{d("ecdsa", "0.19.0", 1), d("gitdep", "", 1), d("pycrypto", "2.6.1", 1), d("rsa", "4.9", 1)}},
		{"pom/pom.xml", parsePom, []Dep{d("com.google.crypto.tink:tink", "1.24.0", 1), d("org.bouncycastle:bcprov-jdk15on", "1.70", 1), d("org.mindrot:jbcrypt", "", 1)}},
		{"gradle/gradle.lockfile", parseGradleLock, []Dep{d("com.google.crypto.tink:tink", "1.24.0", 3), d("org.bouncycastle:bcprov-jdk18on", "1.87", 2)}},
		{"csproj/app.csproj", parseCsproj, []Dep{d("BouncyCastle", "1.8.9", 1), d("NSec.Cryptography", "26.4.0", 1)}},
		{"nugetlock/packages.lock.json", parseNugetLock, []Dep{d("Portable.BouncyCastle", "1.9.0", 1)}},
		{"cargo/Cargo.lock", parseCargoLock, []Dep{d("ml-kem", "0.3.4", 13), d("ring", "0.17.14", 5)}},
	}
	for _, c := range cases {
		b, err := os.ReadFile(filepath.Join("testdata", c.file))
		if err != nil {
			t.Fatal(err)
		}
		got, err := c.parse(b)
		if err != nil {
			t.Errorf("%s: %v", c.file, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %v\nwant %v", c.file, got, c.want)
		}
	}
}

func TestMalformedIsAnError(t *testing.T) {
	bad := map[string]struct {
		parse func([]byte) ([]Dep, error)
		in    string
	}{
		"gomod no module":   {parseGoMod, "require a v1\n"},
		"gomod open block":  {parseGoMod, "module m\nrequire (\n a v1\n"},
		"gomod bad require": {parseGoMod, "module m\nrequire a\n"},
		"packagelock":       {parsePackageLock, "{"},
		"pnpm":              {parsePnpmLock, "packages: [\n"},
		"yarn v1 junk":      {parseYarnLock, "this is not a lockfile\n"},
		"yarn berry":        {parseYarnLock, "__metadata:\n  version: [\n"},
		"requirements":      {parseRequirements, "!!!\n"},
		"poetry no name":    {parsePoetryLock, "[[package]]\nversion = \"1\"\n"},
		"poetry bad string": {parsePoetryLock, "[[package]]\nname = \"x\nversion = \"1\"\n"},
		"pipfile":           {parsePipfileLock, "[]"},
		"pom":               {parsePom, "<project><dependencies>"},
		"pom wrong root":    {parsePom, "<other/>"},
		"gradle":            {parseGradleLock, "not-a-coordinate\n"},
		"csproj":            {parseCsproj, "<Project>"},
		"nuget lock":        {parseNugetLock, "x"},
		"cargo":             {parseCargoLock, "[[package]]\nname = x\n"},
	}
	for n, c := range bad {
		if _, err := c.parse([]byte(c.in)); err == nil {
			t.Errorf("%s: accepted", n)
		}
	}
}

func TestEmptyFilesParse(t *testing.T) {
	for n, p := range map[string]func([]byte) ([]Dep, error){
		"requirements": parseRequirements, "yarn": parseYarnLock, "gradle": parseGradleLock,
		"poetry": parsePoetryLock, "cargo": parseCargoLock,
	} {
		if got, err := p(nil); err != nil || len(got) != 0 {
			t.Errorf("%s: %v %v", n, got, err)
		}
	}
}

func FuzzGoMod(f *testing.F)        { fuzz(f, "gomod/go.mod", parseGoMod) }
func FuzzPackageLock(f *testing.F)  { fuzz(f, "packagelock/v3.json", parsePackageLock) }
func FuzzPnpmLock(f *testing.F)     { fuzz(f, "pnpm/v6.yaml", parsePnpmLock) }
func FuzzYarnLock(f *testing.F)     { fuzz(f, "yarn/v1.lock", parseYarnLock) }
func FuzzYarnBerry(f *testing.F)    { fuzz(f, "yarn/berry.lock", parseYarnLock) }
func FuzzRequirements(f *testing.F) { fuzz(f, "requirements/requirements.txt", parseRequirements) }
func FuzzPoetryLock(f *testing.F)   { fuzz(f, "poetry/poetry.lock", parsePoetryLock) }
func FuzzPipfileLock(f *testing.F)  { fuzz(f, "pipfile/Pipfile.lock", parsePipfileLock) }
func FuzzPom(f *testing.F)          { fuzz(f, "pom/pom.xml", parsePom) }
func FuzzGradleLock(f *testing.F)   { fuzz(f, "gradle/gradle.lockfile", parseGradleLock) }
func FuzzCsproj(f *testing.F)       { fuzz(f, "csproj/app.csproj", parseCsproj) }
func FuzzNugetLock(f *testing.F)    { fuzz(f, "nugetlock/packages.lock.json", parseNugetLock) }
func FuzzCargoLock(f *testing.F)    { fuzz(f, "cargo/Cargo.lock", parseCargoLock) }

func fuzz(f *testing.F, seed string, parse func([]byte) ([]Dep, error)) {
	b, err := os.ReadFile(filepath.Join("testdata", seed))
	if err != nil {
		f.Fatal(err)
	}
	f.Add(b)
	f.Fuzz(func(t *testing.T, in []byte) { _, _ = parse(in) })
}
