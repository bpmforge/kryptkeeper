// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package homemade

import (
	"context"
	"fmt"
	"math"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/codescan/config"
)

// The reference values in these tests are typed from the standards, not read
// back from tables.go, so a bad copy there cannot pass its own test:
//
//   - FIPS 197 (https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.197-upd1.pdf)
//     Table 4, SBOX(): row x=0 is 63 7c 77 7b f2 6b 6f c5 30 01 67 2b fe d7 ab
//     76; the worked example is SBOX({53}) = {ed}.
//   - FIPS 180-4 (https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf)
//     section 4.2.2: SHA-256 K begins 428a2f98 71374491 b5c0fbcf e9b5dba5
//     3956c25b 59f111f1 923f82a4 ab1c5ed5 and ends c67178f2; section 4.2.1:
//     SHA-1 K is 5a827999, 6ed9eba1, 8f1bbcdc, ca62c1d6.
//   - RFC 1321 (https://www.rfc-editor.org/rfc/rfc1321.txt) appendix A.3: MD5
//     T begins d76aa478 e8c7b756 242070db c1bdceee f57c0faf 4787c62a
//     a8304613 fd469501 and ends eb86d391.
var (
	sboxHead   = []uint32{0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76}
	sha256Head = []uint32{0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5}
	md5Head    = []uint32{0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501}
	sha1Consts = []uint32{0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6}
)

var exts = map[string]string{
	"go": ".go", "java": ".java", "python": ".py", "javascript": ".js", "typescript": ".ts",
	"csharp": ".cs", "c": ".c", "cpp": ".cpp",
}

// scan runs the detector through the real engine over one file.
func scan(t *testing.T, name, src string, tests ...string) *codescan.Result {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	if len(tests) > 0 {
		cfg.Paths.Tests = tests
	}
	res, err := codescan.Run(context.Background(), codescan.Options{
		Root: dir, Config: cfg, Detectors: []codescan.Detector{New()}, ScannerVersion: "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// detect runs the detector on a source string directly, for the languages the
// walker does not assign (c, cpp).
func detect(t *testing.T, lang, src string) []codescan.Hit {
	t.Helper()
	rs := mustRules(t)
	hits, err := New().Detect(context.Background(), &codescan.File{Language: lang, Content: []byte(src)}, rs)
	if err != nil {
		t.Fatal(err)
	}
	return hits
}

func hex32(v uint32) string { return fmt.Sprintf("0x%08x", v) }
func hex8(v uint32) string  { return fmt.Sprintf("0x%02x", v) }

// render writes values as an array literal in the language's syntax, perLine
// to a line.
func render(lang string, vals []string, perLine int) string {
	var rows []string
	for i := 0; i < len(vals); i += perLine {
		rows = append(rows, "\t"+strings.Join(vals[i:min(i+perLine, len(vals))], ", "))
	}
	body := strings.Join(rows, ",\n")
	switch lang {
	case "go":
		return "package x\n\nvar t = []uint32{\n" + body + ",\n}\n"
	case "java":
		return "class X {\n  static final int[] T = {\n" + body + "\n  };\n}\n"
	case "python":
		return "T = [\n" + body + "\n]\n"
	case "csharp":
		return "class X { static readonly uint[] T = {\n" + body + "\n}; }\n"
	case "c", "cpp":
		return "static const unsigned T[] = {\n" + body + "\n};\n"
	}
	return "const T = [\n" + body + "\n];\n"
}

func fmtAll(vals []uint32, f func(uint32) string) []string {
	out := make([]string, len(vals))
	for i, v := range vals {
		out[i] = f(v)
	}
	return out
}

func dec(v uint32) string { return fmt.Sprint(v) }

func algs(res *codescan.Result) []string {
	var out []string
	for _, f := range res.Findings {
		out = append(out, f.RuleID+":"+f.Algorithm)
	}
	return out
}

func eq(t *testing.T, got []string, want ...string) {
	t.Helper()
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestReferenceTables(t *testing.T) {
	// The tables are standards data: check them against each other and
	// against the standards' own definitions.
	if len(aesSbox) != 256 {
		t.Fatalf("sbox has %d entries", len(aesSbox))
	}
	seen := map[uint16]bool{}
	for _, v := range aesSbox {
		seen[v] = true
	}
	if len(seen) != 256 {
		t.Error("the S-box is a permutation of 0..255")
	}
	for i, v := range sboxHead {
		if uint32(aesSbox[i]) != v {
			t.Errorf("sbox[%d] = %#x, FIPS 197 says %#x", i, aesSbox[i], v)
		}
	}
	if aesSbox[0x53] != 0xed {
		t.Errorf("SBOX({53}) = %#x, FIPS 197 says {ed}", aesSbox[0x53])
	}
	for i, v := range sha256Head {
		if sha256K[i] != v {
			t.Errorf("sha256K[%d] = %#x, FIPS 180-4 says %#x", i, sha256K[i], v)
		}
	}
	for i, v := range md5Head {
		if md5T[i] != v {
			t.Errorf("md5T[%d] = %#x, RFC 1321 says %#x", i, md5T[i], v)
		}
	}
	if sha256K[63] != 0xc67178f2 || md5T[63] != 0xeb86d391 {
		t.Error("last constants differ from the standards")
	}
	if sha1K != [4]uint32(sha1Consts) {
		t.Errorf("sha1K = %v", sha1K)
	}
	// FIPS 180-4 4.2.2: the first 32 bits of the fractional part of the cube
	// roots of the first 64 primes.
	for i, p := range firstPrimes(64) {
		if got := cubeRootFraction32(p); got != sha256K[i] {
			t.Errorf("sha256K[%d] = %#x, cube root of %d gives %#x", i, sha256K[i], p, got)
		}
	}
	// RFC 1321 3.4: T[i] = floor(2^32 * abs(sin(i))), i in radians.
	for i := range md5T {
		if want := uint32(math.Abs(math.Sin(float64(i+1))) * (1 << 32)); md5T[i] != want {
			t.Errorf("md5T[%d] = %#x, the sine formula gives %#x", i, md5T[i], want)
		}
	}
}

func firstPrimes(n int) []int {
	var out []int
	for c := 2; len(out) < n; c++ {
		ok := true
		for _, p := range out {
			if c%p == 0 {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, c)
		}
	}
	return out
}

// cubeRootFraction32 is floor(2^32 * frac(cbrt(p))), by integer cube root of
// p * 2^96.
func cubeRootFraction32(p int) uint32 {
	n := new(big.Int).Lsh(big.NewInt(int64(p)), 96)
	lo, hi := big.NewInt(0), new(big.Int).Lsh(big.NewInt(1), 64)
	for lo.Cmp(hi) < 0 {
		mid := new(big.Int).Rsh(new(big.Int).Add(new(big.Int).Add(lo, hi), big.NewInt(1)), 1)
		if new(big.Int).Exp(mid, big.NewInt(3), nil).Cmp(n) <= 0 {
			lo = mid
		} else {
			hi = new(big.Int).Sub(mid, big.NewInt(1))
		}
	}
	return uint32(lo.Uint64()) // the low 32 bits are the fraction
}

func TestConstantTables(t *testing.T) {
	cases := []struct {
		name string
		vals []string
		want string
	}{
		{"aes hex", fmtAll(sboxHead, hex8), "KK0501:AES"},
		{"aes decimal", fmtAll(sboxHead, dec), "KK0501:AES"},
		{"aes mixed radix", append(fmtAll(sboxHead[:8], hex8), fmtAll(sboxHead[8:], dec)...), "KK0501:AES"},
		{"aes eight is enough", fmtAll(sboxHead[:8], hex8), "KK0501:AES"},
		{"aes run in the second half of the head", fmtAll(sboxHead[8:], hex8), "KK0501:AES"},
		{"aes seven is not", fmtAll(sboxHead[:7], hex8), ""},
		{"aes run broken", append(fmtAll(sboxHead[:6], hex8), append([]string{"0x00"}, fmtAll(sboxHead[6:12], hex8)...)...), ""},
		{"aes run too late", fmtAll(sboxHead[9:], hex8), ""},
		{"sha256 hex", fmtAll(sha256Head, hex32), "KK0501:SHA-256"},
		{"sha256 decimal", fmtAll(sha256Head, dec), "KK0501:SHA-256"},
		{"sha256 seven is not", fmtAll(sha256Head[:7], hex32), ""},
		{"sha256 not from the start", fmtAll(sha256Head[1:], hex32), ""},
		{"md5 hex", fmtAll(md5Head, hex32), "KK0501:MD5"},
		{"md5 decimal", fmtAll(md5Head, dec), "KK0501:MD5"},
		{"md5 seven is not", fmtAll(md5Head[:7], hex32), ""},
	}
	for _, lang := range []string{"go", "java", "python", "javascript", "typescript", "csharp"} {
		for _, c := range cases {
			t.Run(lang+"/"+c.name, func(t *testing.T) {
				for _, perLine := range []int{16, 3} { // one row and split across lines
					res := scan(t, "x"+exts[lang], render(lang, c.vals, perLine))
					if c.want == "" {
						eq(t, algs(res))
					} else {
						eq(t, algs(res), c.want)
					}
				}
			})
		}
	}
}

func TestConstantTablesCAndCpp(t *testing.T) {
	for _, lang := range []string{"c", "cpp"} {
		hits := detect(t, lang, render(lang, fmtAll(md5Head, hex32), 4))
		if len(hits) != 1 || hits[0].Algorithm != "MD5" {
			t.Errorf("%s: %+v", lang, hits)
		}
	}
}

func TestSignedAndSuffixedLiterals(t *testing.T) {
	// A Java byte table writes the S-box with signed bytes and casts, a word
	// table with L or u suffixes and a leading minus for words over 2^31.
	signed := make([]string, len(sboxHead))
	for i, v := range sboxHead {
		signed[i] = fmt.Sprintf("(byte) %d", int8(v))
	}
	eq(t, algs(scan(t, "X.java", render("java", signed, 4))), "KK0501:AES")
	words := make([]string, len(md5Head))
	for i, v := range md5Head {
		words[i] = fmt.Sprintf("%d", int32(v))
	}
	eq(t, algs(scan(t, "X.java", render("java", words, 4))), "KK0501:MD5")
	suffixed := make([]string, len(sha256Head))
	for i, v := range sha256Head {
		suffixed[i] = fmt.Sprintf("0x%08xUL", v)
	}
	eq(t, algs(scan(t, "x.cs", render("csharp", suffixed, 4))), "KK0501:SHA-256")
	sep := make([]string, len(sha256Head))
	for i, v := range sha256Head {
		sep[i] = fmt.Sprintf("0x%04x_%04xn", v>>16, v&0xffff)
	}
	eq(t, algs(scan(t, "x.js", render("javascript", sep, 4))), "KK0501:SHA-256")
}

func TestConstantTablesInCommentsAndStrings(t *testing.T) {
	vals := strings.Join(fmtAll(md5Head, hex32), ", ")
	for _, c := range []struct{ file, src string }{
		{"x.go", "package x\n// " + vals + "\n/* " + vals + " */\nvar s = \"" + vals + "\"\nvar r = `" + vals + "`\n"},
		{"X.java", "class X { // " + vals + "\n /* " + vals + " */ String s = \"" + vals + "\"; }\n"},
		{"x.py", "# " + vals + "\ns = \"" + vals + "\"\nd = '''" + vals + "'''\n"},
		{"x.js", "// " + vals + "\n/* " + vals + " */\nconst s = `" + vals + "`;\nconst q = '" + vals + "';\n"},
		{"x.cs", "// " + vals + "\nclass X { string s = @\"" + vals + "\"; }\n"},
	} {
		eq(t, algs(scan(t, c.file, c.src)))
	}
}

func TestSHA1Constants(t *testing.T) {
	// SHA-1 code names its four constants one by one rather than in a row.
	src := func(vals []uint32) string {
		var b strings.Builder
		b.WriteString("package x\n\nconst (\n")
		for i, v := range vals {
			fmt.Fprintf(&b, "\tk%d = %s\n", i, hex32(v))
		}
		b.WriteString(")\n")
		return b.String()
	}
	res := scan(t, "x.go", src(sha1Consts))
	eq(t, algs(res), "KK0501:SHA-1")
	if len(res.Findings) == 1 && res.Findings[0].Line != 4 {
		t.Errorf("the hit is at the first constant, line 4; got %d", res.Findings[0].Line)
	}
	eq(t, algs(scan(t, "x.go", src(sha1Consts[:3]))))
	eq(t, algs(scan(t, "x.go", src(append([]uint32{0xdeadbeef}, sha1Consts[1:]...)))))
	// Order does not matter, and the hit is at whichever comes first.
	rev := []uint32{sha1Consts[3], sha1Consts[2], sha1Consts[1], sha1Consts[0]}
	eq(t, algs(scan(t, "x.go", src(rev))), "KK0501:SHA-1")
	eq(t, algs(scan(t, "x.py", "K = (0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6)\n")), "KK0501:SHA-1")
}

func TestOneHitPerTablePerFile(t *testing.T) {
	src := render("go", fmtAll(md5Head, hex32), 8) + "\nvar again = []uint32{" + strings.Join(fmtAll(md5Head, hex32), ",") + "}\n"
	res := scan(t, "x.go", src)
	if len(res.Findings) != 1 || res.Findings[0].Line != 4 {
		t.Errorf("want one hit on the first literal (line 4): %+v", res.Findings)
	}
	both := render("go", fmtAll(md5Head, hex32), 8) + "var b = []uint32{" + strings.Join(fmtAll(sha256Head, hex32), ",") + "}\n"
	eq(t, algs(scan(t, "x.go", both)), "KK0501:MD5", "KK0501:SHA-256")
}

func TestFindingShape(t *testing.T) {
	res := scan(t, "x.go", render("go", fmtAll(md5Head, hex32), 8))
	if len(res.Findings) != 1 {
		t.Fatalf("%+v", res.Findings)
	}
	f := res.Findings[0]
	if f.Code != "code.homemade_crypto" || f.Severity != "medium" || f.Confidence != "high" || f.Line != 4 || f.Column != 2 {
		t.Errorf("%+v", f)
	}
	if len(res.Usages) != 0 {
		t.Errorf("a home-made hit is not a crypto API use, so it must not raise code.wrapper_bypass: %+v", res.Usages)
	}
}

func TestTextbookRSA(t *testing.T) {
	pos := map[string]string{
		"x.py":   "def enc(m, e, n):\n    return pow(m, e, n)\n",
		"y.py":   "c = pow(m, key.d, key.modulus)\n",
		"z.py":   "c = pow(m, mod=n, exp=e)\n", // keyword form is read through its names too
		"X.java": "class X { Object f(BigInteger m, BigInteger e, BigInteger n) { return m.modPow(e, n); } }\n",
		"Y.java": "class Y { Object f() { return m.modPow(key.getPrivateExponent(), key.getModulus()); } }\n",
		"x.cs":   "class X { object F() { return BigInteger.ModPow(m, e, n); } }\n",
		"x.js":   "const c = modPow(m, pubExp, modulus);\n",
		"y.js":   "const c = x.modPow(d, n);\n",
		"z.js":   "const c = powMod(m, privateExponent, N);\n",
		"x.ts":   "const c = m.modPow(e, n);\n",
		"x.go":   "package x\nimport \"math/big\"\nfunc f(m, e, n *big.Int) *big.Int { return new(big.Int).Exp(m, e, n) }\n",
		"y.go":   "package x\nimport \"math/big\"\nfunc f(m *big.Int, k Key) *big.Int { return m.Exp(m, k.D, k.N) }\n",
	}
	for name, src := range pos {
		res := scan(t, name, src)
		eq(t, algs(res), "KK0502:RSA")
		if len(res.Findings) == 1 {
			f := res.Findings[0]
			if f.Confidence != "medium" || f.Code != "code.homemade_crypto" || f.Severity != "medium" {
				t.Errorf("%s: %+v", name, f)
			}
		}
	}
	neg := map[string]string{
		"x.py":   "a = pow(2, 10)\nb = pow(base, exp, size)\nc = pow(m, e)\nd = math.pow(m, e, n)\n",
		"X.java": "class X { Object f() { return m.modPow(a, b) + m.modPow(e, k) + m.modPow(x, n) + m.pow(e); } }\n",
		"x.cs":   "class X { object F() { return BigInteger.ModPow(m, p, q) + BigInteger.Pow(e, n); } }\n",
		"x.js":   "const c = modPow(m, a, b); const d = Math.pow(e, n); const f = e.modPow(n);\n",
		"x.go":   "package x\nimport \"math/big\"\nfunc f(m, e, n *big.Int) { m.Exp(m, a, nil); m.Exp(m, e, p); m.Exp(e, e) }\n",
		// No math/big import: Exp is some other method.
		"y.go": "package x\nfunc f(m, e, n T) T { return m.Exp(m, e, n) }\n",
		// Names inside comments and strings never count.
		"z.go": "package x\nimport \"math/big\"\n// new(big.Int).Exp(m, e, n)\nvar s = \"new(big.Int).Exp(m, e, n)\"\n",
		"y.py": "# pow(m, e, n)\ns = 'pow(m, e, n)'\n",
	}
	for name, src := range neg {
		eq(t, algs(scan(t, name, src)))
	}
}

func TestTextbookRSAPosition(t *testing.T) {
	res := scan(t, "x.py", "import x\n\ndef f(m, e, n):\n    return 1 + pow(m, e, n)\n")
	if len(res.Findings) != 1 || res.Findings[0].Line != 4 || res.Findings[0].Column != 16 {
		t.Errorf("%+v", res.Findings)
	}
}

func TestExclusions(t *testing.T) {
	src := render("go", fmtAll(md5Head, hex32), 8)
	rsa := "c = pow(m, e, n)\n"
	for _, p := range []string{
		"vendor/x.go", "a/vendor/b/x.go", "third_party/x.go", "node_modules/x.go", "external/x.go",
		"bouncycastle/x.go", "src/org/bouncycastle/x.go", "pkg/cryptography/x.go", "pycryptodome/x.go",
		"crypto-js/x.go", "node-forge/x.go", "noble/x.go", "node_modules/@noble/x.go", "circl/x.go",
		"golang.org/x/crypto/x.go", "x/crypto/md5/x.go", "VENDOR/x.go",
	} {
		eq(t, algs(scan(t, p, src)))
		eq(t, algs(scan(t, strings.TrimSuffix(p, ".go")+".py", rsa)))
	}
	// Names that merely contain a library's name, or whose file is named for
	// one, are the repository's own code.
	for _, p := range []string{"bouncycastle.go", "myvendor/x.go", "x/cryptography-notes/x.go", "x/y/crypto/x.go", "cryptox/x.go"} {
		eq(t, algs(scan(t, p, src)), "KK0501:MD5")
	}
}

func TestTestFilesAreExcluded(t *testing.T) {
	src := render("go", fmtAll(md5Head, hex32), 8)
	eq(t, algs(scan(t, "x_test.go", src)))
	eq(t, algs(scan(t, "testdata/x.go", src)))
	eq(t, algs(scan(t, "spec/x.go", src, "spec/**")))
	eq(t, algs(scan(t, "x.go", src, "spec/**")), "KK0501:MD5")
}

func TestAcceptsLanguages(t *testing.T) {
	d := New()
	for lang, want := range map[string]bool{
		"go": true, "java": true, "python": true, "javascript": true, "typescript": true,
		"csharp": true, "c": true, "cpp": true, "": false, "rust": false,
	} {
		if got := d.Accepts(&codescan.File{Path: "a/b", Language: lang}); got != want {
			t.Errorf("Accepts(%q) = %v", lang, got)
		}
	}
}

func FuzzTables(f *testing.F) {
	f.Add("go", "package x\nvar t = []uint32{0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501}\n")
	f.Add("java", "int[] t = { -680876936, -389564586, 606105819, -1044525330, -176418897, 1200080426, -1473231341, -45705983 };")
	f.Add("python", "t = [0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5]\nx = pow(m, e, n)")
	f.Add("csharp", "var c = BigInteger.ModPow(m, e, n); // 0x5a827999 0x6ed9eba1")
	f.Add("javascript", "const a = 0xFF_FFn, b = -0x1; const c = x.modPow(d, n)")
	f.Fuzz(func(t *testing.T, lang, src string) {
		rs := mustRules(t)
		hits, err := New().Detect(context.Background(), &codescan.File{Language: lang, Content: []byte(src)}, rs)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range hits {
			if h.Line < 1 || h.Column < 1 || h.Algorithm == "" || h.Usage != nil {
				t.Errorf("bad hit %+v", h)
			}
		}
		if n := parseNumber(src); n.ok && n.v < 0 {
			t.Errorf("parseNumber(%q) = %d", src, n.v)
		}
	})
}

// A minified or bundled copy of a library, or build output, is vendored code.
func TestBundledAndBuildOutputAreExcluded(t *testing.T) {
	src := render("go", fmtAll(md5Head, hex32), 8)
	for _, p := range []string{"dist/x.go", "pkg/build/x.go", "a/dist/b/x.go", "lib/x.min.js", "web/app.bundle.js", "DIST/x.go"} {
		eq(t, algs(scan(t, p, src)))
	}
	// Whole names only: no other path heuristic.
	for _, p := range []string{"distribution/x.go", "builder/x.go", "rebuild/x.go", "lib/x.min.go", "lib/x.bundle.go"} {
		eq(t, algs(scan(t, p, src)), "KK0501:MD5")
	}
}
