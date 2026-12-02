// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package codescan_test is the rule coverage harness (W42-17): every
// (rule, language) pair the embedded rules list needs at least two positive and
// two negative samples, and each sample is run through the shipped detector
// set, so a rule that stops firing, or starts firing on safe code, fails PR CI.
package codescan_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/catalogue"
	"kryptkeeper/internal/codescan/cli"
	"kryptkeeper/internal/codescan/rules"
	"kryptkeeper/internal/codescan/syntax"
)

const (
	syntaxCorpus = "../../internal/codescan/syntax/testdata"
	minSamples   = 2
)

// synthesised are the codes the engine raises itself from comments and
// configuration, not from a detector reading a sample file; their own package
// tests cover them.
var synthesised = map[string]bool{
	"code.suppression_without_reason": true,
	"code.wrapper_bypass":             true,
}

type sample struct {
	name  string
	pos   bool
	files map[string][]byte // path relative to the scan root
}

func TestRuleCoverage(t *testing.T) {
	rs, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	cat, err := catalogue.Load()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := syntax.NewEngine(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close(context.Background()) })
	dets := cli.Detectors(eng, cat)
	gen := &keyGen{rsa: map[int]*rsa.PrivateKey{}}

	var short []string
	pairs := 0
	for i := range rs.Rules {
		r := &rs.Rules[i]
		if synthesised[r.Code] {
			continue
		}
		for _, lang := range r.Languages {
			var samples []sample
			for _, dir := range corpusDirs(r.ID, lang) {
				more, err := loadSamples(dir, gen)
				if err != nil {
					t.Fatalf("%s/%s: %v", r.ID, lang, err)
				}
				samples = append(samples, more...)
			}
			pairs++
			pos, neg := 0, 0
			for _, s := range samples {
				if s.pos {
					pos++
				} else {
					neg++
				}
				t.Run(r.ID+"/"+lang+"/"+s.name, func(t *testing.T) {
					got := scan(t, dets, rs, s)
					if s.pos && !got[r.ID] {
						t.Errorf("positive sample raised no %s finding (got %v)", r.ID, keys(got))
					}
					if !s.pos && got[r.ID] {
						t.Errorf("negative sample raised %s", r.ID)
					}
				})
			}
			if pos < minSamples || neg < minSamples {
				short = append(short, fmt.Sprintf("%s/%s: %d positive, %d negative", r.ID, lang, pos, neg))
			}
		}
	}
	t.Logf("%d (rule, language) pairs checked", pairs)
	if len(short) > 0 {
		t.Errorf("pairs with fewer than %d positive or %d negative samples:\n  %s", minSamples, minSamples, strings.Join(short, "\n  "))
	}
}

// corpusDirs maps a rule and language to the folders holding its samples.
// Syntax-language samples live beside the detector that owns them; the
// typescript rules are the javascript rules, so their corpus here adds the
// javascript samples renamed to .ts.
func corpusDirs(id, lang string) []string {
	switch lang {
	case "go":
		return []string{filepath.Join("corpus", "go", id)}
	case "typescript":
		return []string{filepath.Join(syntaxCorpus, lang, id), filepath.Join("corpus", lang, id)}
	case "java", "python", "javascript", "csharp":
		return []string{filepath.Join(syntaxCorpus, lang, id)}
	}
	switch {
	case id >= "KK0300" && id < "KK0400":
		return []string{filepath.Join("corpus", "keys", id)}
	case id >= "KK0400" && id < "KK0500":
		return []string{filepath.Join("corpus", "deps", id)}
	}
	return []string{filepath.Join("corpus", "any", id)}
}

func scan(t *testing.T, dets []codescan.Detector, rs *rules.Set, s sample) map[string]bool {
	t.Helper()
	root := t.TempDir()
	for p, b := range s.files {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := codescan.Run(context.Background(), codescan.Options{
		Profile: profileOf(s), Root: root, Rules: rs, Detectors: dets, ScannerVersion: "coverage",
		AllowPartial: true, Now: func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, f := range res.Findings {
		out[f.RuleID] = true
	}
	return out
}

// profileOf reads a "// profile: <name>" first line, the convention the Go
// detector's own snippets use for a rule that only fires under a stricter
// profile.
func profileOf(s sample) string {
	for _, b := range s.files {
		if rest, ok := strings.CutPrefix(string(b), "// profile: "); ok {
			name, _, _ := strings.Cut(rest, "\n")
			return strings.TrimSpace(name)
		}
	}
	return ""
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// loadSamples reads one rule's folder. A pos_* or neg_* entry is a sample: a
// file (one-file sample; a trailing .txt is dropped so the corpus never
// compiles or parses as live code) or a folder (a repository fragment, used
// for manifests whose file name matters). gen.txt generates key material.
func loadSamples(dir string, gen *keyGen) ([]sample, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []sample
	for _, e := range entries {
		name := e.Name()
		if name == "gen.txt" {
			gs, err := gen.samples(filepath.Join(dir, name))
			if err != nil {
				return nil, err
			}
			out = append(out, gs...)
			continue
		}
		pos := strings.HasPrefix(name, "pos")
		if !pos && !strings.HasPrefix(name, "neg") {
			continue
		}
		s := sample{name: name, pos: pos, files: map[string][]byte{}}
		if e.IsDir() {
			err = filepath.WalkDir(filepath.Join(dir, name), func(p string, d os.DirEntry, werr error) error {
				if werr != nil || d.IsDir() {
					return werr
				}
				b, rerr := os.ReadFile(p)
				rel, _ := filepath.Rel(filepath.Join(dir, name), p)
				s.files[filepath.ToSlash(rel)] = b
				return rerr
			})
		} else {
			var b []byte
			if b, err = os.ReadFile(filepath.Join(dir, name)); err == nil {
				s.files[strings.TrimSuffix(name, ".txt")] = b
			}
		}
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// keyGen turns gen.txt lines ("<file> <kind> [args]") into samples. Keys are
// generated per run and never written into the repository (CLAUDE.md).
type keyGen struct{ rsa map[int]*rsa.PrivateKey }

func (g *keyGen) rsaKey(bits int) (*rsa.PrivateKey, error) {
	if k, ok := g.rsa[bits]; ok {
		return k, nil
	}
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err == nil {
		g.rsa[bits] = k
	}
	return k, err
}

func block(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func (g *keyGen) samples(path string) ([]sample, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []sample
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 || strings.HasPrefix(f[0], "#") {
			continue
		}
		data, err := g.make(f[1:])
		if err != nil {
			return nil, fmt.Errorf("%s: %q: %w", path, line, err)
		}
		out = append(out, sample{name: f[0], pos: strings.HasPrefix(f[0], "pos"), files: map[string][]byte{f[0]: data}})
	}
	return out, nil
}

func atoi(a []string, i int) int {
	if i >= len(a) {
		return 0
	}
	n, _ := strconv.Atoi(a[i])
	return n
}

func (g *keyGen) make(a []string) ([]byte, error) {
	switch a[0] {
	case "rsa-pkcs8", "rsa-pkcs1", "rsa-public":
		k, err := g.rsaKey(atoi(a, 1))
		if err != nil {
			return nil, err
		}
		switch a[0] {
		case "rsa-pkcs1":
			return block("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(k)), nil
		case "rsa-pkcs8":
			der, err := x509.MarshalPKCS8PrivateKey(k)
			return block("PRIVATE KEY", der), err
		}
		der, err := x509.MarshalPKIXPublicKey(k.Public())
		return block("PUBLIC KEY", der), err
	case "ec-pkcs8":
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		return block("PRIVATE KEY", der), err
	case "ed25519-pkcs8":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		return block("PRIVATE KEY", der), err
	case "cert-rsa":
		k, err := g.rsaKey(atoi(a, 1))
		if err != nil {
			return nil, err
		}
		alg := x509.SHA256WithRSA
		if len(a) > 2 && a[2] == "sha1" {
			alg = x509.SHA1WithRSA
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "coverage corpus"},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(90 * 24 * time.Hour), SignatureAlgorithm: alg,
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, k.Public(), k)
		return block("CERTIFICATE", der), err
	case "jks":
		return append([]byte{0xFE, 0xED, 0xFE, 0xED}, random(256)...), nil
	case "p12":
		return append([]byte{0x30, 0x82, 0x01, 0x2c, 0x02, 0x01, 0x03, 0x30}, random(256)...), nil
	case "text":
		return []byte("Release notes\n\nNothing cryptographic in this file.\n"), nil
	}
	return nil, fmt.Errorf("unknown kind %q", a[0])
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}
