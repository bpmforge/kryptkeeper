// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"kryptkeeper/internal/cryptoinventory"
)

// TestCBOMCarriesVolumeAndTransitKeys pins W44-13: volume keys and Vault
// transit keys are crypto assets with an algorithm and a width, and nothing
// else about the key.
func TestCBOMCarriesVolumeAndTransitKeys(t *testing.T) {
	e := newCryptoEnv(t)
	const marker = "KEY-BYTES-MARKER-7f3a"
	e.seed("", "src1", cryptoinventory.Result{Assets: []cryptoinventory.Asset{
		{Kind: cryptoinventory.KindKey, Subtype: "luks-volume-key", NativeID: "volume-key/aa", Name: "LUKS2 1234abcd", Algorithm: "aes-xts-plain64",
			StrengthBits: 256, Usage: "ENCRYPT_DECRYPT", State: "active", Custody: "host", PQCReadiness: "quantum_safe",
			Attributes: cryptoinventory.Attributes{"cipher": "aes-xts-plain64"}},
		{Kind: cryptoinventory.KindKey, Subtype: "bitlocker-fvek", NativeID: "volume-key/bb", Name: "BitLocker C:", Algorithm: "AES-CBC", StrengthBits: 128, State: "active"},
		{Kind: cryptoinventory.KindKey, Subtype: "filevault-volume-key", NativeID: "volume-key/cc", Name: "FileVault", Algorithm: "aes-xts", StrengthBits: 256, State: "active"},
		{Kind: cryptoinventory.KindKey, Subtype: "vault-transit-key", NativeID: "transit/app", Name: "app", Algorithm: "AES-256-GCM", StrengthBits: 256,
			Usage: "encrypt,decrypt", State: "enabled", Custody: cryptoinventory.CustodyCustomerManaged, PQCReadiness: "quantum_safe",
			Attributes: cryptoinventory.Attributes{"exportable": false}},
		{Kind: cryptoinventory.KindResource, Subtype: "host-volume", NativeID: "vol/1", Name: "/", Encryption: "host_fde",
			Attributes: cryptoinventory.Attributes{"note": marker}},
	}})
	doc, err := buildCBOMFor(context.Background(), AuthPrincipal{SuperAdmin: true}, nil, nil, nil, e.svc)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]cbomComponent{}
	for _, c := range doc.Components {
		byName[c.Name] = c
	}
	luks := byName["LUKS2 1234abcd"].CryptoProperties
	if luks == nil || luks.RelatedCryptoMaterial == nil || luks.RelatedCryptoMaterial.Type != "secret-key" ||
		luks.RelatedCryptoMaterial.Size != 256 || luks.RelatedCryptoMaterial.AlgorithmRef != "algorithm:aes-xts-plain64" {
		t.Fatalf("luks key: %+v", luks)
	}
	if a := byName["aes-xts-plain64"].CryptoProperties; a == nil || a.AlgorithmProperties.Primitive != "block-cipher" || a.AlgorithmProperties.Mode != "other" {
		t.Errorf("luks algorithm: %+v", a)
	}
	if m := byName["BitLocker C:"].CryptoProperties.RelatedCryptoMaterial; m.Size != 128 {
		t.Errorf("bitlocker size: %d", m.Size)
	}
	if a := byName["AES-CBC"].CryptoProperties; a == nil || a.AlgorithmProperties.Mode != "cbc" {
		t.Errorf("bitlocker algorithm: %+v", a)
	}
	if m := byName["app"].CryptoProperties.RelatedCryptoMaterial; m.Type != "secret-key" || m.Size != 256 || m.AlgorithmRef != "algorithm:AES-256-GCM" {
		t.Errorf("transit key: %+v", m)
	}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(marker)) {
		t.Error("an asset attribute reached the CBOM")
	}
	if !strings.Contains(string(raw), "host_fde") {
		t.Error("the volume's encryption is missing")
	}
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if err := compileCycloneDX16(t).Validate(v); err != nil {
		t.Fatalf("not valid CycloneDX 1.6: %v", err)
	}
}
