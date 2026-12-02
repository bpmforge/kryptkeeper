// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package golang

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/config"
	"kryptkeeper/internal/codescan/rules"
)

func scanSource(t *testing.T, src, profile string) *codescan.Result {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	if profile != "" {
		cfg.Profile = profile
	}
	res, err := codescan.Run(context.Background(), codescan.Options{
		Root: dir, Config: cfg, Detectors: []codescan.Detector{New()}, ScannerVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func detect(t *testing.T, src string) []codescan.Hit {
	t.Helper()
	rs, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	hits, err := New().Detect(context.Background(), &codescan.File{Path: "x.go", Language: "go", Content: []byte(src)}, rs)
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

var wantRE = regexp.MustCompile(`// want (KK\d{4})(?: alg=(\S+))?(?: bits=(\d+))?`)

type want struct {
	rule, alg  string
	bits, line int
}

func parseWants(src string) []want {
	var out []want
	for i, l := range strings.Split(src, "\n") {
		if m := wantRE.FindStringSubmatch(l); m != nil {
			bits, _ := strconv.Atoi(m[3])
			out = append(out, want{m[1], m[2], bits, i + 1})
		}
	}
	return out
}

func TestRuleSnippets(t *testing.T) {
	rs, err := rules.Load()
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := filepath.Glob("testdata/KK*")
	if err != nil || len(dirs) == 0 {
		t.Fatalf("no snippets: %v", err)
	}
	covered := map[string]int{}
	for _, dir := range dirs {
		id := filepath.Base(dir)
		rule, ok := rs.ByID(id)
		if !ok {
			t.Fatalf("%s: no such rule", id)
		}
		files, _ := filepath.Glob(filepath.Join(dir, "*.go.txt"))
		pos, neg := 0, 0
		for _, f := range files {
			raw, err := os.ReadFile(f)
			if err != nil {
				t.Fatal(err)
			}
			src := string(raw)
			profile := ""
			if rest, ok := strings.CutPrefix(src, "// profile: "); ok {
				profile, _, _ = strings.Cut(rest, "\n")
			}
			isPos := strings.HasPrefix(filepath.Base(f), "pos")
			var wants []want
			for _, w := range parseWants(src) {
				if w.rule == id {
					wants = append(wants, w)
				}
			}
			if isPos {
				pos++
			} else {
				neg++
			}
			t.Run(id+"/"+filepath.Base(f), func(t *testing.T) {
				if isPos && len(wants) == 0 {
					t.Fatal("a positive snippet needs a want marker")
				}
				if !isPos && len(wants) != 0 {
					t.Fatal("a negative snippet must not expect a finding")
				}
				res := scanSource(t, src, profile)
				var got []codescan.Finding
				for _, fd := range res.Findings {
					if fd.RuleID == id {
						got = append(got, fd)
					}
				}
				sort.Slice(got, func(i, j int) bool { return got[i].Line < got[j].Line })
				if len(got) != len(wants) {
					t.Fatalf("findings: got %d, want %d: %+v", len(got), len(wants), got)
				}
				for i, w := range wants {
					g := got[i]
					if g.Line != w.line || g.Severity != rule.Severity || g.Code != rule.Code {
						t.Errorf("finding %d: %+v, want line %d severity %s", i, g, w.line, rule.Severity)
					}
					if w.alg != "" && g.Algorithm != w.alg {
						t.Errorf("finding %d: algorithm %q, want %q", i, g.Algorithm, w.alg)
					}
					if w.bits != 0 && g.KeyBits != w.bits {
						t.Errorf("finding %d: bits %d, want %d", i, g.KeyBits, w.bits)
					}
					if g.Language != "go" || g.Fingerprint == "" {
						t.Errorf("finding %d: %+v", i, g)
					}
				}
			})
		}
		if pos < 2 || neg < 2 {
			t.Errorf("%s: %d positive and %d negative snippets, need 2 and 2", id, pos, neg)
		}
		covered[id] = pos
	}
	for i := range rs.Rules {
		r := &rs.Rules[i]
		if r.AppliesTo("go") && r.ID >= "KK0100" && r.ID <= "KK0199" && covered[r.ID] == 0 {
			t.Errorf("%s has no snippets", r.ID)
		}
	}
}

func TestEveryGoRuleIsInRange(t *testing.T) {
	rs, _ := rules.Load()
	n := 0
	for _, r := range rs.Rules {
		if !r.AppliesTo("go") || len(r.Patterns) == 0 || len(r.Languages) != 1 || r.Languages[0] != "go" {
			continue
		}
		n++
		if r.ID < "KK0100" || r.ID > "KK0199" {
			t.Errorf("%s outside KK0100-KK0199", r.ID)
		}
		if r.GuidanceFor("go") == "" || len(r.References) == 0 {
			t.Errorf("%s: missing guidance or references", r.ID)
		}
	}
	if n != 17 {
		t.Errorf("go rules: %d, want 17", n)
	}
}

func TestAliasDotAndConstFolding(t *testing.T) {
	src := `package p

import (
	m "crypto/md5"
	. "crypto/sha1"
	"crypto/rand"
	rsa2 "crypto/rsa"
)

const (
	base = 1 << 10
	bits = base * 2 // 2048
	small = base / 1
	k512 = 256 + 256
)

func f(b []byte) {
	_ = m.Sum(b)
	_ = Sum(b)
	_, _ = rsa2.GenerateKey(rand.Reader, bits)
	_, _ = rsa2.GenerateKey(rand.Reader, k512)
	_, _ = rsa2.GenerateKey(rand.Reader, small)
}
`
	got := map[string]int{}
	for _, h := range detect(t, src) {
		got[fmt.Sprintf("%s/%s/%d", h.RuleID, h.Algorithm, h.KeyBits)]++
	}
	for _, k := range []string{"KK0101/MD5/0", "KK0102/SHA-1/0", "KK0108/RSA/2048", "KK0108/RSA/512", "KK0117/RSA/512"} {
		if got[k] == 0 {
			t.Errorf("missing %s in %v", k, got)
		}
	}
	if got["KK0108/RSA/0"] != 1 { // base / 1 does not fold: division is unsupported
		t.Errorf("unfolded bits should be recorded with 0: %v", got)
	}
}

func TestUnresolvedBitsIsUsageNotFinding(t *testing.T) {
	res := scanSource(t, `package p

import (
	"crypto/rand"
	"crypto/rsa"
)

func f(bits int) { _, _ = rsa.GenerateKey(rand.Reader, bits) }
`, "")
	for _, fd := range res.Findings {
		if fd.RuleID == "KK0108" {
			t.Fatalf("unresolved size fired: %+v", fd)
		}
	}
	var found bool
	for _, u := range res.Usages {
		if u.Kind == "api_call" && u.Algorithm == "RSA" && u.KeyBits == 0 && u.Library == "crypto/rsa" && u.Language == "go" && u.Line == 8 {
			found = true
		}
	}
	if !found {
		t.Errorf("usage missing: %+v", res.Usages)
	}
}

func TestOneUsagePerCall(t *testing.T) {
	res := scanSource(t, `package p

import (
	"crypto/rand"
	"crypto/rsa"
)

func f() { _, _ = rsa.GenerateKey(rand.Reader, 1024) }
`, "")
	if len(res.Usages) != 1 || res.Usages[0].KeyBits != 1024 {
		t.Errorf("usages: %+v", res.Usages)
	}
}

func TestFunctionNamesAndStatements(t *testing.T) {
	src := `package p

import "crypto/md5"

var top = md5.New()

type T struct{}

func (t *T) A() { go func() { md5.New() }() }

func (t T) B() { md5.New() }

func C[K any](k K) {
	if x := md5.Sum(nil); len(x) > 0 {
		_ = 1
	}
}
`
	hits := detect(t, src)
	var fns []string
	for _, h := range hits {
		if h.RuleID == "KK0101" {
			fns = append(fns, h.Function+"|"+strings.Join(strings.Fields(h.Statement), " "))
		}
	}
	want := []string{"|top = md5.New()", "(*T).A|md5.New()", "(T).B|md5.New()", "C|x := md5.Sum(nil)"}
	if strings.Join(fns, "\n") != strings.Join(want, "\n") {
		t.Errorf("got %q\nwant %q", fns, want)
	}
}

func TestFingerprintStableWhenFunctionMoves(t *testing.T) {
	a := "package p\nimport \"crypto/md5\"\nfunc f() {\n\tmd5.New()\n}\n"
	b := "package p\nimport \"crypto/md5\"\n" + strings.Repeat("// pad\n", 30) + "func f() {\n\tmd5.New()\n}\n"
	ra, rb := scanSource(t, a, ""), scanSource(t, b, "")
	if len(ra.Findings) != 1 || len(rb.Findings) != 1 {
		t.Fatalf("findings: %d %d", len(ra.Findings), len(rb.Findings))
	}
	if ra.Findings[0].Fingerprint != rb.Findings[0].Fingerprint || ra.Findings[0].Line == rb.Findings[0].Line {
		t.Errorf("fingerprint moved: %+v %+v", ra.Findings[0], rb.Findings[0])
	}
}

func TestNoProcessNeeded(t *testing.T) {
	t.Setenv("PATH", "")
	res := scanSource(t, "package p\nimport \"crypto/md5\"\nfunc f() { md5.New() }\n", "")
	if len(res.Findings) != 1 {
		t.Errorf("findings: %+v", res.Findings)
	}
}

func TestAcceptsAndName(t *testing.T) {
	d := New()
	if d.Name() != "go" || !d.Accepts(&codescan.File{Language: "go"}) || d.Accepts(&codescan.File{Language: "java"}) {
		t.Error("accepts or name")
	}
}

func TestParseErrors(t *testing.T) {
	rs, _ := rules.Load()
	// A partial file is still scanned.
	hits, err := New().Detect(context.Background(), &codescan.File{Path: "x.go", Content: []byte("package p\nimport \"crypto/md5\"\nfunc f() { md5.New() }\nfunc g( {")}, rs)
	if err != nil || len(hits) == 0 {
		t.Errorf("partial parse: %v %v", hits, err)
	}
}

func TestCancelledContext(t *testing.T) {
	rs, _ := rules.Load()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := New().Detect(ctx, &codescan.File{Path: "x.go", Content: []byte("package p\nfunc f() {}\n")}, rs); err == nil {
		t.Error("a cancelled context should stop the scan")
	}
}

func TestImportNames(t *testing.T) {
	for in, want := range map[string]string{
		"crypto/md5": "md5", "math/rand/v2": "rand", "github.com/x/y/v3": "y",
		"gopkg.in/yaml.v3": "yaml", "golang.org/x/crypto/bcrypt": "bcrypt", "v2": "v2",
	} {
		if got := importName(in); got != want {
			t.Errorf("importName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestConstFolding(t *testing.T) {
	src := `package p

const (
	a = 5
	b = a << 2
	c = -b + 1
	d = "x" + "y"
	e = int(7)
	f = 0x10 | 1
	g = true
	h = a * 1000000000000
	i = a * 1000000000000000000
	j = 1 << 70
	k = []byte("abc")
	cyc1 = cyc2
	cyc2 = cyc1
	m = 'A'
	n = !g
)
const dup = 1
func z() { const dup = 2 }
func use() { _ = b }
`
	rs, _ := rules.Load()
	_ = rs
	fi := parseInfo(t, src)
	cases := map[string]string{"a": "5", "b": "20", "c": "-19", "d": "xy", "e": "7", "f": "17", "g": "true", "h": "5000000000000", "m": "65", "n": "false"}
	for name, want := range cases {
		v, ok := fi.eval(identOf(name), 0)
		if !ok || v.text() != want {
			t.Errorf("%s = %q (%v), want %s", name, v.text(), ok, want)
		}
	}
	if v, ok := fi.eval(identOf("k"), 0); !ok || v.k != kBytes {
		t.Error("k should fold to bytes")
	}
	for _, name := range []string{"i", "j", "cyc1", "nothing"} {
		if _, ok := fi.eval(identOf(name), 0); ok && name != "i" {
			t.Errorf("%s should not fold", name)
		}
	}
}

// Grading code names weak constants without choosing them: a switch case, a
// comparison or an OID map entry is not a use. Choosing one still is.
func TestInspectingAConstantIsNotAUse(t *testing.T) {
	src := `package p

import "crypto/x509"

var oids = map[string]x509.SignatureAlgorithm{"1.2.840.113549.1.1.5": x509.SHA1WithRSA}

func grade(c *x509.Certificate) bool {
	switch c.SignatureAlgorithm {
	case x509.MD5WithRSA, x509.SHA1WithRSA:
		return false
	}
	return c.SignatureAlgorithm != x509.ECDSAWithSHA1
}

func issue(tpl *x509.Certificate) {
	tpl.SignatureAlgorithm = x509.SHA1WithRSA
}
`
	var lines []int
	for _, h := range detect(t, src) {
		if h.RuleID == "KK0103" {
			lines = append(lines, h.Line)
		}
	}
	if len(lines) != 1 || lines[0] != 16 {
		t.Fatalf("KK0103 hits at lines %v, want only the assignment at 16", lines)
	}
}
