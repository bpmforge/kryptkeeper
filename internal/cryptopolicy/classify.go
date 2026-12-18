// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptopolicy

import (
	"slices"
	"strconv"
	"strings"
)

// Algorithm families.
const (
	FamilyRSA          = "rsa"
	FamilyEC           = "ec"
	FamilyDSA          = "dsa"
	FamilyDH           = "dh"
	FamilyAES          = "aes"
	FamilyChaCha20     = "chacha20"
	FamilyTripleDES    = "3des"
	FamilyDES          = "des"
	FamilyRC4          = "rc4"
	FamilyHMAC         = "hmac"
	FamilyHash         = "hash"
	FamilyMLKEM        = "ml-kem"
	FamilyMLDSA        = "ml-dsa"
	FamilySLHDSA       = "slh-dsa"
	FamilyHashSig      = "stateful-hash-signature" // LMS, XMSS
	FamilyHybrid       = "hybrid-kem"
	FamilyFNDSA        = "fn-dsa"           // FIPS 206, not yet published
	FamilyHQC          = "hqc"              // selected March 2025, FIPS not yet published
	FamilyPreStandard  = "pre-standard-pqc" // Kyber, Dilithium, Falcon, SPHINCS+, NTRU Prime
	FamilySM2          = "sm2"
	FamilyUnrecognised = "unknown"
)

// class is what a name says on its own, before any profile judges it.
type class struct {
	family string
	// strength is classical security strength in bits; 0 means the name and
	// parameters do not say.
	strength int
	// set is the PQC parameter set number (768, 87, 128 ...).
	set int
}

// classify reads an algorithm name as AWS KMS, Azure Key Vault, Google Cloud
// KMS, OpenSSH and common libraries spell it.
func classify(algorithm string, p Parameters) class {
	name := strings.ToUpper(strings.TrimSpace(algorithm))
	if name == "" {
		return class{family: FamilyUnrecognised}
	}
	name = strings.NewReplacer("-", "_", ".", "_", "/", "_", " ", "_", ":", "_").Replace(name)
	if p.Curve != "" {
		name += "_" + strings.NewReplacer("-", "_").Replace(strings.ToUpper(p.Curve))
	}
	tokens := strings.Split(name, "_")
	compact := strings.Join(tokens, "")
	has := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(s string) bool { return strings.Contains(compact, s) })
	}
	token := func(parts ...string) bool {
		return slices.ContainsFunc(parts, func(s string) bool { return slices.Contains(tokens, s) })
	}

	// Post-quantum names first: "ML_DSA" and "SLH_DSA" contain "DSA", and a
	// hybrid name contains its classical half.
	switch {
	case has("XWING"), has("MLKEM") && has("X25519", "X448", "SECP", "P256", "P384"):
		return class{family: FamilyHybrid, strength: 192}
	case has("MLKEM"):
		return pqcClass(FamilyMLKEM, compact, "MLKEM", map[int]int{512: 128, 768: 192, 1024: 256})
	case has("MLDSA"):
		return pqcClass(FamilyMLDSA, compact, "MLDSA", map[int]int{44: 128, 65: 192, 87: 256})
	case has("SLHDSA"):
		c := class{family: FamilySLHDSA}
		for _, n := range []int{128, 192, 256} {
			if i := strings.Index(compact, "SLHDSA"); strings.Contains(compact[i:], strconv.Itoa(n)) {
				c.strength, c.set = n, n
				break
			}
		}
		return c
	case has("FNDSA"):
		return pqcClass(FamilyFNDSA, compact, "FNDSA", map[int]int{512: 128, 1024: 256})
	case token("HQC") || has("HQC128", "HQC192", "HQC256"):
		return pqcClass(FamilyHQC, compact, "HQC", map[int]int{128: 128, 192: 192, 256: 256})
	case token("LMS", "HSS", "XMSS", "XMSSMT"):
		return class{family: FamilyHashSig, strength: 192}
	// sntrup761x25519 (OpenSSH) is post-quantum but not a NIST algorithm;
	// it must match here before X25519 makes it read as classical.
	case has("KYBER", "DILITHIUM", "FALCON", "SPHINCS", "SNTRUP"):
		return class{family: FamilyPreStandard}
	}

	switch {
	case has("HMAC"):
		return class{family: FamilyHMAC, strength: hmacStrength(compact, p.Bits)}
	case has("RSA"):
		return class{family: FamilyRSA, strength: finiteFieldStrength(modulusBits(tokens, compact, p.Bits))}
	case has("ED25519", "X25519", "CURVE25519", "EDWARDS25519"):
		return class{family: FamilyEC, strength: 128}
	case has("ED448", "X448"):
		return class{family: FamilyEC, strength: 224}
	case has("SM2"):
		return class{family: FamilySM2, strength: 128}
	case has("ECC", "ECDSA", "ECDH", "EDDSA", "SECP", "NISTP", "PRIME256V1") || token("EC") || isCurveName(compact):
		return class{family: FamilyEC, strength: curveStrength(compact)}
	case has("DIFFIE", "FFDH") || token("DH", "DHE"):
		return class{family: FamilyDH, strength: finiteFieldStrength(modulusBits(tokens, compact, p.Bits))}
	case token("DSA", "DSS"):
		return class{family: FamilyDSA, strength: finiteFieldStrength(modulusBits(tokens, compact, p.Bits))}
	case has("3DES", "TDEA", "TRIPLEDES", "DESEDE", "DESCBC3"):
		return class{family: FamilyTripleDES, strength: 112}
	case token("DES") || has("DESCBC"):
		return class{family: FamilyDES, strength: 56}
	case has("RC4", "ARCFOUR"):
		return class{family: FamilyRC4}
	case has("CHACHA20"):
		return class{family: FamilyChaCha20, strength: 256}
	case compact == "SYMMETRICDEFAULT" || compact == "GOOGLESYMMETRICENCRYPTION":
		return class{family: FamilyAES, strength: 256}
	case has("AES") || token("OCT"):
		return class{family: FamilyAES, strength: aesStrength(compact, p.Bits)}
	case has("SHA", "MD5"):
		if s, ok := hashStrength(compact); ok {
			return class{family: FamilyHash, strength: s}
		}
	}
	return class{family: FamilyUnrecognised}
}

func pqcClass(family, compact, mark string, strengths map[int]int) class {
	rest := compact[strings.Index(compact, mark)+len(mark):]
	for set, strength := range strengths {
		if strings.HasPrefix(rest, strconv.Itoa(set)) {
			return class{family: family, set: set, strength: strength}
		}
	}
	return class{family: family}
}

// modulusBits takes the explicit parameter, else the first number in the name
// large enough to be a modulus ("rsa-sha2-512" names a hash, not a size).
func modulusBits(tokens []string, compact string, explicit int) int {
	if explicit > 0 {
		return explicit
	}
	for _, t := range tokens {
		if n, err := strconv.Atoi(t); err == nil && n >= 768 {
			return n
		}
	}
	if rest, ok := strings.CutPrefix(compact, "RSA"); ok {
		if n, err := strconv.Atoi(rest); err == nil && n >= 768 {
			return n
		}
	}
	return 0
}

// finiteFieldStrength is SP 800-57 part 1 table 2 for IFC and FFC, rounding a
// size between two rows down.
func finiteFieldStrength(bits int) int {
	switch {
	case bits >= 15360:
		return 256
	case bits >= 7680:
		return 192
	case bits >= 3072:
		return 128
	case bits >= 2048:
		return 112
	case bits >= 1024:
		return 80
	case bits > 0:
		return 1 // known and below every row
	default:
		return 0
	}
}

var curves = []struct {
	names    []string
	strength int
}{
	{[]string{"P521", "SECP521R1"}, 256},
	{[]string{"P384", "SECP384R1", "BRAINPOOLP384"}, 192},
	{[]string{"P256", "SECP256R1", "SECP256K1", "PRIME256V1", "BRAINPOOLP256"}, 128},
	{[]string{"P224", "SECP224R1"}, 112},
	{[]string{"P192", "SECP192R1", "PRIME192V1"}, 80},
}

func curveStrength(compact string) int {
	for _, c := range curves {
		for _, n := range c.names {
			if strings.Contains(compact, n) {
				return c.strength
			}
		}
	}
	return 0
}

func isCurveName(compact string) bool {
	for _, c := range curves {
		if slices.Contains(c.names, compact) || compact == "P256K" {
			return true
		}
	}
	return false
}

// hmacStrength is SP 800-57 part 1 table 3: HMAC keys keep at least the
// strength listed for the hash. AWS spells the hash as the bare number.
func hmacStrength(compact string, bits int) int {
	switch {
	case strings.Contains(compact, "SHA1"):
		return 128
	case strings.Contains(compact, "224"):
		return 192
	case strings.Contains(compact, "256"), strings.Contains(compact, "384"), strings.Contains(compact, "512"):
		return 256
	default:
		return min(bits, 256)
	}
}

func aesStrength(compact string, bits int) int {
	for _, n := range []int{128, 192, 256} {
		if strings.Contains(compact, "AES"+strconv.Itoa(n)) {
			return n
		}
	}
	if bits == 128 || bits == 192 || bits == 256 {
		return bits
	}
	return 0
}

// hashStrength is collision strength: SP 800-57 part 1 table 3 and IR 8547
// table 8.
func hashStrength(compact string) (int, bool) {
	switch {
	case strings.Contains(compact, "MD5"):
		return 1, true
	case compact == "SHA1" || compact == "SHA":
		return 80, true
	case strings.HasSuffix(compact, "224"):
		return 112, true
	case strings.HasSuffix(compact, "256"):
		return 128, true
	case strings.HasSuffix(compact, "384"):
		return 192, true
	case strings.HasSuffix(compact, "512"):
		return 256, true
	}
	return 0, false
}
