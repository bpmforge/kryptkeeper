// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

// OutboundSealer seals and opens a credential payload with the outbound
// credential store's own envelope (Argon2id-derived AES-256-GCM under the
// hub's credential passphrase). Credential rotation (W47-04..06) stages sealed
// envelopes in credential_versions and needs the same encryption the store
// uses, so a rotated secret reads back through the store unchanged.
//
// Open decrypts ANY envelope sealed under the hub's passphrase, so the
// constructor is the one entry point and a test pins its callers
// (TestSecurityCallerLists): only the rotation wiring may hold a sealer. The
// envelope carries no id or tenant binding (the store's own format has none),
// so the caller keeps each envelope with the credential it belongs to.
type OutboundSealer struct{ passphrase []byte }

// NewOutboundSealerFromEnv returns a sealer under the hub's credential
// passphrase, or nil when none is configured (the outbound credential store
// fails closed the same way).
func NewOutboundSealerFromEnv() *OutboundSealer {
	p := outboundCredentialPassphraseFromEnv()
	if len(p) == 0 {
		return nil
	}
	return &OutboundSealer{passphrase: p}
}

// Seal encrypts plaintext into a store envelope.
func (s *OutboundSealer) Seal(plaintext []byte) (string, error) {
	return sealEnvelope(s.passphrase, plaintext)
}

// Open decrypts a store envelope. A destroyed (expired) bootstrap envelope is
// refused by name, as the store does.
func (s *OutboundSealer) Open(envelope string) ([]byte, error) {
	return openEnvelope(s.passphrase, envelope)
}
