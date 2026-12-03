// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// TestAccessFilesCarryKeyProtection pins W44-13: a discovered file's key
// protection facts reach the access items and their JSON, facts only.
func TestAccessFilesCarryKeyProtection(t *testing.T) {
	s := newMigratedDiscoveryStore(t)
	if _, err := s.db.Exec(`INSERT INTO discovered_files (id, tenant, target_id, host, path, kind, mode, posture, key_protection, key_protection_detail, keystore_protection)
 VALUES ('f1', 'acme', '', 'h1', '/etc/app.p12', 'p12', '600', 'standard', 'pem_legacy', 'DES-EDE3-CBC',
 '{"format":"pkcs12","mac_algorithm":"sha1","mac_iterations":1024,"default_password":true}'),
 ('f2', 'acme', '', 'h1', '/etc/plain.pem', 'pem', '644', 'standard', '', '', '{}')`); err != nil {
		t.Fatal(err)
	}
	d := newDBAccessGraphDeps(s.db, false, stubCredList{}, nil, nil, nil)
	rows, err := d.AccessFiles(context.Background(), "acme")
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows %d: %v", len(rows), err)
	}
	byPath := map[string]AccessItem{}
	for _, r := range rows {
		byPath[r.Path] = accessFileItem(r)
	}
	p12 := byPath["/etc/app.p12"]
	if p12.Protection != "pem_legacy" || p12.Detail != "DES-EDE3-CBC" || p12.Keystore == nil || p12.Keystore.MACIterations != 1024 || !p12.Keystore.DefaultPassword {
		t.Fatalf("p12 item: %+v", p12)
	}
	raw, _ := json.Marshal(p12)
	for _, want := range []string{`"key_protection":"pem_legacy"`, `"key_protection_detail":"DES-EDE3-CBC"`, `"keystore":{`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("JSON lacks %s: %s", want, raw)
		}
	}
	plain, _ := json.Marshal(byPath["/etc/plain.pem"])
	if strings.Contains(string(plain), "key_protection") || strings.Contains(string(plain), "keystore") {
		t.Errorf("empty facts must be omitted: %s", plain)
	}
}
