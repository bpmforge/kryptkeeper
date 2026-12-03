// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package vault

import "testing"

func TestAllowlist(t *testing.T) {
	a := allowlist{kv: []string{"secret", "team/kv"}, transit: []string{"transit"}}
	allowed := [][2]string{
		{"GET", "sys/seal-status"}, {"GET", "sys/key-status"}, {"GET", "sys/rotate/config"}, {"GET", "sys/audit"},
		{"GET", "sys/mounts"}, {"POST", "auth/approle/login"},
		{"LIST", "secret/metadata/"}, {"LIST", "secret/metadata/app/"}, {"GET", "secret/metadata/app/db-password"},
		{"GET", "team/kv/metadata/a b/c"}, {"LIST", "team/kv/metadata/"},
		// A secret whose folder is called data is still a metadata read.
		{"GET", "secret/metadata/data/export"},
		{"LIST", "transit/keys"}, {"GET", "transit/keys/signing_key-1"}, {"GET", "transit/keys/export"},
	}
	for _, c := range allowed {
		if err := a.check(c[0], c[1]); err != nil {
			t.Errorf("%s %s refused: %v", c[0], c[1], err)
		}
	}
	refused := [][2]string{
		// the paths the design forbids, as every verb
		{"GET", "secret/data/app/db-password"}, {"LIST", "secret/data/"}, {"POST", "secret/data/app"}, {"PUT", "secret/data/app"},
		{"GET", "secret/export/x"}, {"GET", "transit/export/signing-key/x"}, {"GET", "transit/export/encryption-key/k/1"},
		{"GET", "transit/backup/k"}, {"POST", "transit/encrypt/k"}, {"POST", "transit/decrypt/k"},
		{"POST", "transit/sign/k"}, {"POST", "transit/hmac/k"}, {"POST", "transit/rewrap/k"}, {"POST", "transit/keys/k/rotate"},
		{"POST", "transit/keys/k"}, {"DELETE", "transit/keys/k"}, {"POST", "transit/keys/k/config"}, {"GET", "transit/keys/k/config"},
		{"GET", "transit/keys/a/b"}, {"GET", "transit/keys/"}, {"GET", "transit/keys"}, {"LIST", "transit/keys/k"},
		// write verbs on allowed paths
		{"POST", "sys/seal-status"}, {"DELETE", "secret/metadata/app"}, {"POST", "secret/metadata/app"}, {"PUT", "sys/audit"},
		{"POST", "sys/rotate"}, {"POST", "sys/seal"}, {"POST", "auth/token/create"}, {"GET", "auth/approle/login"},
		// near misses and traversal
		{"GET", "secret/metadata"}, {"GET", "secret/metadata/"}, {"LIST", "secret/metadata"}, {"GET", "secret/metadata/app/"},
		{"GET", "secret/metadata/../data/x"}, {"GET", "secret/metadata/a/./b"}, {"GET", "secret/metadata/a//b"},
		{"GET", "secret/metadata/a%2fb"}, {"GET", "secret/metadata/a?list=true"}, {"GET", "secret/metadata/a#b"},
		{"GET", "/secret/metadata/a"}, {"GET", "secret2/metadata/a"}, {"GET", "other/metadata/a"}, {"GET", "sys/raw/x"},
		{"GET", "sys/mounts/x"}, {"GET", "sys/audit-hash/file"}, {"GET", "sys/seal-status/"}, {"", "sys/mounts"}, {"GET", ""},
		{"GET", "secret/metadata/ab\x00c"}, {"GET", "secret/metadata/a\nb"}, {"GET", "secret/metadata/-----BEGIN"},
		{"GET", "secret/metadata/" + string(make([]byte, 200))},
	}
	for _, c := range refused {
		if err := a.check(c[0], c[1]); err == nil {
			t.Errorf("%s %q accepted", c[0], c[1])
		}
	}
}

func TestAllowlistWithoutMountsReadsNoKVOrTransit(t *testing.T) {
	var a allowlist
	for _, c := range [][2]string{{"LIST", "secret/metadata/"}, {"GET", "secret/metadata/x"}, {"LIST", "transit/keys"}, {"GET", "transit/keys/k"}} {
		if err := a.check(c[0], c[1]); err == nil {
			t.Errorf("%s %s accepted with no mounts", c[0], c[1])
		}
	}
	if err := a.check("GET", "sys/mounts"); err != nil {
		t.Error(err)
	}
}

func TestAllowlistRefusesOperationWordMounts(t *testing.T) {
	a := allowlist{kv: []string{"transit/export/encryption-key", "secret"}, transit: []string{"kv/data"}}
	for _, c := range []struct{ method, path string }{
		{methodGet, "transit/export/encryption-key/metadata/x"},
		{methodList, "transit/export/encryption-key/metadata/"},
		{methodGet, "kv/data/keys/x"},
	} {
		if err := a.check(c.method, c.path); err == nil {
			t.Errorf("%s %s allowed", c.method, c.path)
		}
	}
	if err := a.check(methodGet, "secret/metadata/app/db"); err != nil {
		t.Errorf("plain kv mount refused: %v", err)
	}
}
