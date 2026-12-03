// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptopolicy

import (
	"slices"
	"strings"
	"time"
)

// Judgements behind the host encryption findings (W44-10, D-365). They are
// pure functions of facts the agent reported, so the finding code stays a
// table of rules and the thresholds live next to the profiles.

// DiskCipherWeakness says why a disk cipher is weak, or "" when it is not or
// cannot be judged. Unknown or hardware ciphers are never weak here: the
// first is a missing fact and the second has its own finding.
//
// CBC without XTS is weak whatever its size (no integrity-of-position, and
// watermarking and malleability attacks on LUKS1 cbc-essiv and BitLocker
// AES-CBC), and strengthBits is the AES strength (XTS 512 bits is 256), judged
// against the profile's symmetric floor the way key sizes are elsewhere.
func (p Profile) DiskCipherWeakness(cipher string, strengthBits int, on time.Time) string {
	c := strings.ToLower(strings.TrimSpace(cipher))
	if c == "" || c == "unknown" || c == "hardware" {
		return ""
	}
	if strings.Contains(c, "cbc") && !strings.Contains(c, "xts") {
		return "AES-CBC without XTS"
	}
	if strengthBits > 0 && strings.Contains(c, "aes") {
		if j := p.Evaluate("AES", Parameters{Bits: strengthBits}, on); j.BelowFloor {
			return j.Reason
		}
	}
	return ""
}

// Argon2BelowFloor reports whether a key slot's Argon2 memory (KiB) is under
// the policy floor in MiB. A zero floor turns the check off.
func Argon2BelowFloor(memoryKiB, floorMiB int) bool {
	return floorMiB > 0 && memoryKiB >= 0 && memoryKiB < floorMiB*1024
}

// TPMOnlyUnlock reports whether a TPM with no PIN is the only way in apart
// from a recovery key: a stolen powered-off device then unlocks itself.
// Any other method (a passphrase slot, a PIN, a startup key, FIDO2, network)
// means somebody must supply something. A LUKS passphrase slot may be a
// recovery passphrase, but the header cannot tell, and unknown never raises.
func TPMOnlyUnlock(unlock []string) bool {
	if !slices.Contains(unlock, "tpm") {
		return false
	}
	for _, u := range unlock {
		if u != "tpm" && u != "recovery_key" {
			return false
		}
	}
	return true
}

// ModeGrantsGroupOrOtherRead reports whether a file mode, as the agent sends
// it (octal "0640" or the ten-character "-rw-r-----" form), lets anyone but
// the owner read the file. An unreadable or unrecognised mode is false.
func ModeGrantsGroupOrOtherRead(mode string) bool {
	switch {
	case len(mode) == 10 && strings.ContainsAny(mode[:1], "-dlbcps"):
		return mode[4] == 'r' || mode[7] == 'r'
	case len(mode) >= 3 && len(mode) <= 4:
		for _, ch := range mode {
			if ch < '0' || ch > '7' {
				return false
			}
		}
		g, o := mode[len(mode)-2]-'0', mode[len(mode)-1]-'0'
		return g&4 != 0 || o&4 != 0
	}
	return false
}
