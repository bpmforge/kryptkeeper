// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package hostcrypto

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// checkParsed holds whatever a parser accepted to the same bar as the hub: it
// must validate, and must be small.
func checkParsed(t *testing.T, l Layer) {
	t.Helper()
	r := Report{Status: StatusOK, Volumes: []Volume{{Mount: "/", Role: RoleOS, Encryption: EncHostFDE, Layers: []Layer{l}}}}
	if err := r.Validate(); err != nil {
		t.Fatalf("parsed layer fails validation: %v", err)
	}
}

func seedHeaders(f *testing.F, prefix string) {
	files, _ := filepath.Glob(filepath.Join("testdata", "luks", prefix+"*.hdr"))
	for _, p := range files {
		if b, err := os.ReadFile(p); err == nil {
			f.Add(b)
		}
	}
}

func FuzzLUKS1Header(f *testing.F) {
	seedHeaders(f, "luks1")
	var s [8]l1Slot
	s[2] = l1Slot{true, 1 << 31}
	f.Add(buildLUKS1("aes", "xts-plain64", "sha256", 64, s))
	f.Add([]byte("LUKS\xba\xbe\x00\x01"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if l, err := ReadLUKS1Header(bytes.NewReader(data)); err == nil {
			checkParsed(t, l)
		}
		if l, err := ReadLUKSHeader(bytes.NewReader(data)); err == nil {
			checkParsed(t, l)
		}
	})
}

func FuzzLUKS2Header(f *testing.F) {
	seedHeaders(f, "luks2")
	f.Add(buildLUKS2(f, fixtureDoc(), 16384))
	f.Add(buildLUKS2(f, m{"keyslots": m{"0": m{"type": "luks2", "key_size": 64}}, "digests": m{"0": m{"keyslots": []string{"0"}, "segments": []string{"0"}}}, "segments": m{"0": m{"encryption": "x"}}}, 16384))
	f.Fuzz(func(t *testing.T, data []byte) {
		if l, err := ReadLUKS2Header(bytes.NewReader(data)); err == nil {
			checkParsed(t, l)
		}
		if l, err := ReadLUKSHeader(bytes.NewReader(data)); err == nil {
			checkParsed(t, l)
		}
	})
}
