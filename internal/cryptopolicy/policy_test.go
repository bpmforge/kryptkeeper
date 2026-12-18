// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptopolicy

import (
	"go/parser"
	"go/token"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var today = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

func TestNIST2030(t *testing.T) {
	const (
		t2  = "SP 800-57pt1 table 2"
		t3  = "SP 800-57pt1 table 3"
		ir2 = "IR 8547 tables 2 and 4"
		irS = "IR 8547 4.1.3 and tables 6, 8"
		fps = "FIPS 203/204/205, IR 8547 tables 3 and 5"
		a   = "SP 800-131A"
	)
	cases := []struct {
		alg      string
		params   Parameters
		strength int
		quantum  string
		verdict  string
		cite     string
	}{
		// AWS KMS key specs.
		{"SYMMETRIC_DEFAULT", Parameters{}, 256, QuantumSafe, Pass, irS},
		{"RSA_2048", Parameters{}, 112, Vulnerable, Warn, ir2},
		{"RSA_3072", Parameters{}, 128, Vulnerable, Warn, t2},
		{"RSA_4096", Parameters{}, 128, Vulnerable, Warn, t2},
		{"ECC_NIST_P256", Parameters{}, 128, Vulnerable, Warn, t2},
		{"ECC_NIST_P384", Parameters{}, 192, Vulnerable, Warn, t2},
		{"ECC_NIST_P521", Parameters{}, 256, Vulnerable, Warn, t2},
		{"ECC_SECG_P256K1", Parameters{}, 128, Vulnerable, Warn, ir2},
		{"ECC_NIST_EDWARDS25519", Parameters{}, 128, Vulnerable, Warn, ir2},
		{"HMAC_224", Parameters{}, 192, QuantumSafe, Pass, t3},
		{"HMAC_256", Parameters{}, 256, QuantumSafe, Pass, t3},
		{"HMAC_512", Parameters{}, 256, QuantumSafe, Pass, t3},
		{"ML_DSA_44", Parameters{}, 128, QuantumSafe, Pass, fps},
		{"ML_DSA_65", Parameters{}, 192, QuantumSafe, Pass, fps},
		{"ML_DSA_87", Parameters{}, 256, QuantumSafe, Pass, fps},
		{"SM2", Parameters{}, 128, Vulnerable, Warn, a},
		// Azure Key Vault kty and curve.
		{"RSA", Parameters{}, 0, Vulnerable, Warn, ir2},
		{"RSA", Parameters{Bits: 2048}, 112, Vulnerable, Warn, t2},
		{"RSA-HSM", Parameters{Bits: 4096}, 128, Vulnerable, Warn, t2},
		{"EC-P-256", Parameters{}, 128, Vulnerable, Warn, t2},
		{"EC-HSM-P-384", Parameters{}, 192, Vulnerable, Warn, t2},
		{"EC-P-256K", Parameters{}, 128, Vulnerable, Warn, ir2},
		{"EC", Parameters{Curve: "P-521"}, 256, Vulnerable, Warn, t2},
		{"P-521", Parameters{}, 256, Vulnerable, Warn, t2},
		{"oct", Parameters{}, 0, Unknown, Warn, a},
		{"oct-HSM", Parameters{Bits: 256}, 256, QuantumSafe, Pass, irS},
		{"oct-HSM", Parameters{Bits: 128}, 128, QuantumWeakened, Pass, irS},
		// Google Cloud KMS algorithm names.
		{"GOOGLE_SYMMETRIC_ENCRYPTION", Parameters{}, 256, QuantumSafe, Pass, irS},
		{"AES_128_GCM", Parameters{}, 128, QuantumWeakened, Pass, irS},
		{"AES_256_CBC", Parameters{}, 256, QuantumSafe, Pass, irS},
		{"EXTERNAL_SYMMETRIC_ENCRYPTION", Parameters{}, 0, Unknown, Warn, a},
		{"RSA_SIGN_PSS_2048_SHA256", Parameters{}, 112, Vulnerable, Warn, t2},
		{"RSA_SIGN_RAW_PKCS1_4096", Parameters{}, 128, Vulnerable, Warn, t2},
		{"RSA_DECRYPT_OAEP_3072_SHA1", Parameters{}, 128, Vulnerable, Warn, t2},
		{"EC_SIGN_P256_SHA256", Parameters{}, 128, Vulnerable, Warn, t2},
		{"EC_SIGN_P384_SHA384", Parameters{}, 192, Vulnerable, Warn, t2},
		{"EC_SIGN_SECP256K1_SHA256", Parameters{}, 128, Vulnerable, Warn, ir2},
		{"EC_SIGN_ED25519", Parameters{}, 128, Vulnerable, Warn, ir2},
		{"HMAC_SHA1", Parameters{}, 128, QuantumWeakened, Pass, t3},
		{"HMAC_SHA256", Parameters{}, 256, QuantumSafe, Pass, t3},
		{"PQ_SIGN_ML_DSA_65", Parameters{}, 192, QuantumSafe, Pass, fps},
		{"PQ_SIGN_SLH_DSA_SHA2_128S", Parameters{}, 128, QuantumSafe, Pass, fps},
		{"PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256", Parameters{}, 128, QuantumSafe, Pass, fps},
		{"ML_KEM_768", Parameters{}, 192, QuantumSafe, Pass, fps},
		{"ML-KEM-1024", Parameters{}, 256, QuantumSafe, Pass, fps},
		{"KEM_XWING", Parameters{}, 192, QuantumSafe, Pass, "IR 8547 3.2.1 hybrid"},
		{"X25519MLKEM768", Parameters{}, 192, QuantumSafe, Pass, "IR 8547 3.2.1 hybrid"},
		// SSH and library spellings.
		{"Ed25519", Parameters{}, 128, Vulnerable, Warn, ir2},
		{"ssh-rsa", Parameters{}, 0, Vulnerable, Warn, ir2},
		{"rsa-sha2-512", Parameters{}, 0, Vulnerable, Warn, ir2},
		{"ECDSA_P384", Parameters{}, 192, Vulnerable, Warn, t2},
		{"ecdsa-sha2-nistp256", Parameters{}, 128, Vulnerable, Warn, t2},
		{"ecdsa-sha2-nistp521", Parameters{}, 256, Vulnerable, Warn, t2},
		{"DSA", Parameters{}, 0, Vulnerable, Warn, ir2},
		{"ssh-dss", Parameters{Bits: 1024}, 80, Vulnerable, Fail, a},
		{"ssh-mldsa-65", Parameters{}, 192, QuantumSafe, Pass, fps},
		{"DILITHIUM3", Parameters{}, 0, QuantumSafe, Warn, "pre-standard"},
		{"FALCON-512", Parameters{}, 0, QuantumSafe, Warn, "pre-standard"},
		{"FN-DSA-512", Parameters{}, 128, QuantumSafe, Warn, "FIPS 206 unpublished"},
		{"FN-DSA-1024", Parameters{}, 256, QuantumSafe, Warn, "FIPS 206 unpublished"},
		{"HQC-128", Parameters{}, 128, QuantumSafe, Warn, "HQC FIPS unpublished"},
		{"HQC", Parameters{}, 0, QuantumSafe, Warn, "HQC FIPS unpublished"},
		// SSH key exchange names.
		{"mlkem768x25519-sha256", Parameters{}, 192, QuantumSafe, Pass, "IR 8547 3.2.1 hybrid"},
		{"mlkem1024nistp384-sha384", Parameters{}, 192, QuantumSafe, Pass, "IR 8547 3.2.1 hybrid"},
		{"sntrup761x25519-sha512@openssh.com", Parameters{}, 0, QuantumSafe, Warn, "not NIST"},
		{"SecP384r1MLKEM1024", Parameters{}, 192, QuantumSafe, Pass, "RFC 10024 hybrid"},
		{"MLKEM1024", Parameters{}, 256, QuantumSafe, Pass, fps},
		{"RSA_1024", Parameters{}, 80, Vulnerable, Fail, a},
		{"RSA", Parameters{Bits: 512}, 0, Vulnerable, Fail, a},
		{"DH", Parameters{Bits: 2048}, 112, Vulnerable, Warn, ir2},
		{"X25519", Parameters{}, 128, Vulnerable, Warn, ir2},
		{"SHA-1", Parameters{}, 80, QuantumWeakened, Fail, a},
		{"MD5", Parameters{}, 0, QuantumWeakened, Fail, a},
		{"SHA-224", Parameters{}, 112, QuantumWeakened, Warn, irS},
		{"SHA-256", Parameters{}, 128, QuantumSafe, Pass, t3},
		{"SHA3-384", Parameters{}, 192, QuantumSafe, Pass, t3},
		{"SHA-512", Parameters{}, 256, QuantumSafe, Pass, t3},
		{"AES256", Parameters{}, 256, QuantumSafe, Pass, irS},
		{"DES-EDE3-CBC", Parameters{}, 112, QuantumWeakened, Fail, a},
		{"DES-CBC", Parameters{}, 56, QuantumWeakened, Fail, a},
		{"RC4", Parameters{}, 0, QuantumWeakened, Fail, a},
		{"ChaCha20-Poly1305", Parameters{}, 256, QuantumSafe, Warn, a},
		// Never a pass for what the policy does not know.
		{"", Parameters{}, 0, Unknown, Warn, "D-338"},
		{"SOMETHING_NEW", Parameters{}, 0, Unknown, Warn, "D-338"},
		{"SHA", Parameters{}, 80, QuantumWeakened, Fail, a},
	}
	for _, c := range cases {
		got := Default().Evaluate(c.alg, c.params, today)
		if got.StrengthBits != c.strength || got.Quantum != c.quantum || got.Verdict != c.verdict {
			t.Errorf("%q %+v: got %d/%s/%s, want %d/%s/%s (%s)", c.alg, c.params,
				got.StrengthBits, got.Quantum, got.Verdict, c.strength, c.quantum, c.verdict, c.cite)
		}
		if got.Reason == "" || got.BelowFloor != (got.Verdict == Fail) {
			t.Errorf("%q: reason %q below floor %v", c.alg, got.Reason, got.BelowFloor)
		}
	}
}

func TestTransitionDates(t *testing.T) {
	cnsa, ok := ProfileByName(ProfileCNSA20)
	if !ok {
		t.Fatal("cnsa-2.0 missing")
	}
	day := func(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 12, 0, 0, 0, time.UTC) }
	cases := []struct {
		profile Profile
		alg     string
		on      time.Time
		want    string
	}{
		{Default(), "RSA_2048", day(2035, 12, 31), Warn}, // IR 8547 table 2: disallowed after 2035
		{Default(), "RSA_2048", day(2036, 1, 1), Fail},
		{Default(), "ECC_NIST_P384", day(2036, 1, 1), Fail},
		{Default(), "ML_DSA_65", day(2040, 1, 1), Pass},
		{Default(), "SHA-224", day(2030, 12, 31), Warn}, // IR 8547 4.1.3
		{Default(), "SHA-224", day(2031, 1, 1), Fail},
		{Default(), "AES_128_GCM", day(2040, 1, 1), Pass}, // IR 8547 table 6: category 1
		{cnsa, "SYMMETRIC_DEFAULT", today, Pass},
		{cnsa, "AES_128_GCM", today, Fail},
		{cnsa, "SHA-256", today, Fail},
		{cnsa, "SHA-384", today, Pass},
		{cnsa, "HMAC_224", today, Fail},
		{cnsa, "HMAC_384", today, Pass},
		{cnsa, "RSA_2048", today, Fail},
		{cnsa, "RSA_3072", day(2032, 12, 31), Warn},
		{cnsa, "RSA_3072", day(2033, 1, 1), Fail},
		{cnsa, "ECC_NIST_P256", today, Fail},
		{cnsa, "ECC_NIST_P384", today, Warn},
		{cnsa, "ML_KEM_768", today, Fail},
		{cnsa, "ML_KEM_1024", today, Pass},
		{cnsa, "ML_DSA_65", today, Fail},
		{cnsa, "ML_DSA_87", today, Pass},
		{cnsa, "PQ_SIGN_SLH_DSA_SHA2_128S", today, Fail},
		{cnsa, "LMS", today, Pass},
		{cnsa, "KEM_XWING", today, Fail},
		{cnsa, "RSA", today, Warn},
		{cnsa, "SOMETHING_NEW", today, Warn},
	}
	for _, c := range cases {
		if got := c.profile.Evaluate(c.alg, Parameters{}, c.on); got.Verdict != c.want {
			t.Errorf("%s %s on %s: %s (%s), want %s", c.profile.Name(), c.alg, c.on.Format("2006-01-02"), got.Verdict, got.Reason, c.want)
		}
	}
}

func TestProfileByName(t *testing.T) {
	if p, ok := ProfileByName(""); !ok || p.Name() != ProfileNIST2030 {
		t.Errorf("empty name: %v %v", p.Name(), ok)
	}
	if _, ok := ProfileByName("fips-186"); ok {
		t.Error("unknown profile accepted")
	}
	if (Profile{}).Name() != ProfileNIST2030 {
		t.Error("zero profile must be the default")
	}
	if s := DefaultSettings(); s.RequireCustomerManagedKeys || s.Profile != ProfileNIST2030 {
		t.Errorf("defaults: %+v", s)
	}
}

// The 1.4 scanner links this package without the hub.
func TestImportsOnlyTheStandardLibrary(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, imp := range parsed.Imports {
			path := strings.Trim(imp.Path.Value, `"`)
			if first, _, _ := strings.Cut(path, "/"); strings.Contains(first, ".") || first == "kryptkeeper" {
				t.Errorf("%s imports %s", f, path)
			}
		}
	}
}
