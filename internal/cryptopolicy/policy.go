// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package cryptopolicy is the one strength policy for keys, resources and
// (from 1.4) code (D-338, D-343). It imports only the standard library so a
// scanner can use it without the hub.
//
// Sources: NIST SP 800-57 part 1 rev. 5 (security strengths), SP 800-131A
// rev. 2 (floors), NIST IR 8547, October 2026 (transition dates), and the NSA
// CNSA 2.0 suite and timeline.
package cryptopolicy

import "time"

// Quantum labels.
const (
	QuantumSafe     = "quantum_safe"
	QuantumWeakened = "quantum_weakened"
	Vulnerable      = "vulnerable"
	Unknown         = "unknown"
)

// Verdicts.
const (
	Pass = "pass"
	Warn = "warn"
	Fail = "fail"
)

// Profile names.
const (
	ProfileNIST2030 = "nist-2030"
	ProfileCNSA20   = "cnsa-2.0"
)

// Version changes whenever a verdict or a date changes.
const Version = "2026-12-18"

// Parameters add what an algorithm name leaves out.
type Parameters struct {
	Bits  int    // RSA or DH modulus size, or symmetric key size
	Curve string // elliptic curve name
}

// Result is the judgement of one algorithm on one date.
type Result struct {
	Family string `json:"family"`
	// PublicKey marks asymmetric algorithms.
	PublicKey    bool   `json:"public_key"`
	StrengthBits int    `json:"strength_bits"` // 0 = unknown
	Quantum      string `json:"quantum"`
	Verdict      string `json:"verdict"`
	// BelowFloor is set when the profile refuses the algorithm on that date.
	BelowFloor bool   `json:"below_floor"`
	Reason     string `json:"reason"`
}

// Profile is a named rule set. The zero value is nist-2030.
type Profile struct{ name string }

// Default is the profile that applies when a tenant sets none.
func Default() Profile { return Profile{ProfileNIST2030} }

// ProfileByName returns the named profile; "" is the default.
func ProfileByName(name string) (Profile, bool) {
	switch name {
	case "", ProfileNIST2030:
		return Default(), true
	case ProfileCNSA20:
		return Profile{ProfileCNSA20}, true
	default:
		return Profile{}, false
	}
}

func (p Profile) Name() string {
	if p.name == "" {
		return ProfileNIST2030
	}
	return p.name
}

func date(year int) time.Time { return time.Date(year, 1, 1, 0, 0, 0, 0, time.UTC) }

var (
	// IR 8547: "deprecate ... after 2030 and disallow ... after 2035".
	nistDeprecated = date(2031)
	nistDisallowed = date(2036)
	// CNSA 2.0 timeline: web and cloud services use the suite exclusively by 2033.
	cnsaExclusive = date(2033)
)

func isPublicKey(family string) bool {
	switch family {
	case FamilyRSA, FamilyEC, FamilyDSA, FamilyDH, FamilySM2, FamilyMLKEM, FamilyMLDSA, FamilySLHDSA,
		FamilyHashSig, FamilyHybrid, FamilyPreStandard, FamilyFNDSA, FamilyHQC:
		return true
	}
	return false
}

func quantumLabel(c class) string {
	switch c.family {
	case FamilyRSA, FamilyEC, FamilyDSA, FamilyDH, FamilySM2:
		return Vulnerable
	case FamilyMLKEM, FamilyMLDSA, FamilySLHDSA, FamilyHashSig, FamilyHybrid, FamilyPreStandard, FamilyFNDSA, FamilyHQC:
		return QuantumSafe
	case FamilyAES, FamilyChaCha20, FamilyHMAC:
		switch {
		case c.strength >= 192:
			return QuantumSafe
		case c.strength > 0:
			return QuantumWeakened
		}
		return Unknown
	case FamilyHash:
		// IR 8547 table 8: SHA-256 and up meet category 2 or better.
		if c.strength >= 128 {
			return QuantumSafe
		}
		return QuantumWeakened
	case FamilyTripleDES, FamilyDES, FamilyRC4:
		return QuantumWeakened
	}
	return Unknown
}

// Evaluate judges an algorithm on a date. An algorithm the policy does not
// recognise is unknown and never passes.
func (p Profile) Evaluate(algorithm string, params Parameters, on time.Time) Result {
	c := classify(algorithm, params)
	strength := c.strength
	if strength == 1 { // known, and below every row of the table
		strength = 0
	}
	r := Result{Family: c.family, PublicKey: isPublicKey(c.family), StrengthBits: strength, Quantum: quantumLabel(c)}
	if p.Name() == ProfileCNSA20 {
		r.Verdict, r.Reason = judgeCNSA(c, on)
	} else {
		r.Verdict, r.Reason = judgeNIST(c, on)
	}
	r.BelowFloor = r.Verdict == Fail
	return r
}

func judgeNIST(c class, on time.Time) (string, string) {
	switch c.family {
	case FamilyUnrecognised:
		return Warn, "algorithm not recognised"
	case FamilyDES, FamilyRC4:
		return Fail, "not an approved algorithm (SP 800-131A)"
	case FamilyTripleDES:
		return Fail, "TDEA encryption is disallowed after 2023 (SP 800-131A)"
	case FamilyChaCha20, FamilySM2:
		return Warn, "not a NIST-approved algorithm"
	case FamilyPreStandard:
		return Warn, "post-quantum algorithm that is not a NIST standard; move to FIPS 203, 204 or 205"
	case FamilyFNDSA:
		// No FIPS 206 draft had been published as of December 2026.
		return Warn, "FN-DSA (FIPS 206) is not yet a published standard; use ML-DSA until it is"
	case FamilyHQC:
		return Warn, "HQC is not yet a published standard; use ML-KEM (FIPS 203)"
	case FamilyMLKEM, FamilyMLDSA, FamilySLHDSA, FamilyHashSig, FamilyHybrid:
		return Pass, "post-quantum algorithm"
	}
	if c.strength == 0 {
		return Warn, "key size not reported"
	}
	if c.strength < 112 {
		return Fail, "below 112-bit security strength (SP 800-131A)"
	}
	switch c.family {
	case FamilyRSA, FamilyEC, FamilyDSA, FamilyDH:
		switch {
		case !on.Before(nistDisallowed):
			return Fail, "quantum-vulnerable public-key algorithms are disallowed after 2035 (IR 8547)"
		case !on.Before(nistDeprecated):
			return Warn, "deprecated since 2031, disallowed after 2035 (IR 8547)"
		default:
			return Warn, "quantum-vulnerable: deprecated after 2030, disallowed after 2035 (IR 8547)"
		}
	case FamilyAES, FamilyHMAC, FamilyHash:
		if c.strength == 112 {
			if !on.Before(nistDeprecated) {
				return Fail, "112-bit symmetric and hash use is disallowed after 2030 (IR 8547)"
			}
			return Warn, "112-bit security strength is disallowed after 2030 (IR 8547)"
		}
	}
	return Pass, "meets the profile"
}

func judgeCNSA(c class, on time.Time) (string, string) {
	switch c.family {
	case FamilyUnrecognised:
		return Warn, "algorithm not recognised"
	case FamilyAES:
		if c.strength == 0 {
			return Warn, "key size not reported"
		}
		if c.strength == 256 {
			return Pass, "CNSA 2.0 symmetric algorithm"
		}
	case FamilyHash:
		if c.strength >= 192 {
			return Pass, "CNSA 2.0 hash"
		}
	case FamilyHMAC:
		if c.strength == 0 {
			return Warn, "key size not reported"
		}
		if c.strength >= 256 {
			return Pass, "meets the CNSA 2.0 strength"
		}
	case FamilyMLKEM:
		if c.set == 1024 {
			return Pass, "CNSA 2.0 key establishment"
		}
	case FamilyMLDSA:
		if c.set == 87 {
			return Pass, "CNSA 2.0 signature"
		}
	case FamilyHashSig:
		return Pass, "CNSA 2.0 firmware and software signing"
	case FamilyRSA, FamilyEC, FamilyDH:
		if c.strength == 0 {
			return Warn, "key size not reported"
		}
		// The CNSA 1.0 floors (RSA and DH 3072, P-384) bridge the transition.
		meets := (c.family != FamilyEC && c.strength >= 128) || (c.family == FamilyEC && c.strength >= 192)
		if meets && on.Before(cnsaExclusive) {
			return Warn, "allowed only during the CNSA 2.0 transition, which ends in 2033 for cloud services"
		}
	}
	return Fail, "not in the CNSA 2.0 suite"
}

// Settings are a tenant's choices on top of a profile.
type Settings struct {
	Profile string `json:"profile"`
	// RequireCustomerManagedKeys turns on resource.provider_managed_key.
	RequireCustomerManagedKeys bool `json:"require_customer_managed_keys"`
	MaxRotationDays            int  `json:"max_rotation_days"`
	SecretMaxAgeDays           int  `json:"secret_max_age_days"`
	ImportExpiryWindowDays     int  `json:"import_expiry_window_days"`
	// Bluetooth (W43-04, D-354): the shortest LE key and controller minimum
	// accepted, whether Secure-Connections-only mode is required, and the age
	// after which an unchanged bond is stale.
	BTMinLEKeyBytes int  `json:"bt_min_le_key_bytes"`
	BTRequireSCOnly bool `json:"bt_require_sc_only"`
	BTStaleBondDays int  `json:"bt_stale_bond_days"`
	// Automation accounts (W43-11, D-355): the age after which a local secret
	// is overdue for rotation, and the days without use after which an account
	// is unused.
	AccountSecretMaxAgeDays int `json:"account_secret_max_age_days"`
	AccountUnusedDays       int `json:"account_unused_days"`
	// Host encryption (W44-10, D-365): the Argon2 memory floor of a disk
	// key slot, the PKCS#12 MAC iteration floor, the age after which an
	// unrotated Vault keyring is stale, and whether an Azure Key Vault
	// secret must carry an expiry.
	DiskMinArgon2MiB         int  `json:"disk_min_argon2_mib"`
	KeystoreMinMACIterations int  `json:"keystore_min_mac_iterations"`
	VaultKeyringMaxAgeDays   int  `json:"vault_keyring_max_age_days"`
	SecretRequireExpiry      bool `json:"secret_require_expiry"`
}

// DefaultSettings applies to a tenant that has set nothing.
func DefaultSettings() Settings {
	return Settings{Profile: ProfileNIST2030, MaxRotationDays: 365, SecretMaxAgeDays: 365, ImportExpiryWindowDays: 30,
		BTMinLEKeyBytes: 16, BTStaleBondDays: 365,
		AccountSecretMaxAgeDays: 365, AccountUnusedDays: 90,
		DiskMinArgon2MiB: 64, KeystoreMinMACIterations: 2048, VaultKeyringMaxAgeDays: 365}
}
