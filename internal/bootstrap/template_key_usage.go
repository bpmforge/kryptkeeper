// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import "strings"

// templateKeyUsage drops keyEncipherment and dataEncipherment from a template
// whose allowed algorithms include no RSA key. Issuance already strips them
// from every non-RSA leaf (ca.leafKeyUsage: RFC 5480 for EC, RFC 8410 for
// Ed25519, and the ML-DSA profile forbid them), so a template that kept them
// described certificates it can never issue: the console showed
// "digitalSignature, keyEncipherment" on an ECDSA-P256-only template. An empty
// algorithm list allows RSA, so it keeps the bits for RSA requests.
func templateKeyUsage(keyUsage, allowedAlgorithms []string) []string {
	if len(allowedAlgorithms) == 0 {
		return keyUsage
	}
	for _, a := range allowedAlgorithms {
		if strings.HasPrefix(strings.ToUpper(strings.TrimSpace(a)), "RSA") {
			return keyUsage
		}
	}
	out := make([]string, 0, len(keyUsage))
	for _, ku := range keyUsage {
		switch strings.ToLower(strings.TrimSpace(ku)) {
		case "keyencipherment", "dataencipherment":
			continue
		}
		out = append(out, ku)
	}
	if len(out) == len(keyUsage) {
		return keyUsage
	}
	return out
}
