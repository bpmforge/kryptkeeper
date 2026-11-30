// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestTemplateKeyUsageDropsEnciphermentWithoutRSA(t *testing.T) {
	both := []string{"digitalSignature", "keyEncipherment"}
	cases := []struct {
		name string
		ku   []string
		algs []string
		want []string
	}{
		{"ECDSA only", both, []string{"ECDSA-P256"}, []string{"digitalSignature"}},
		{"ML-DSA and Ed25519", []string{"digitalSignature", "dataEncipherment", "keyEncipherment"}, []string{"ML-DSA-65", "Ed25519"}, []string{"digitalSignature"}},
		{"RSA allowed", both, []string{"ECDSA", "RSA"}, both},
		{"RSA size form", both, []string{"rsa-3072"}, both},
		{"no algorithm list allows RSA", both, nil, both},
		{"case-insensitive bit names", []string{"DigitalSignature", "KeyEncipherment"}, []string{"ECDSA"}, []string{"DigitalSignature"}},
	}
	for _, c := range cases {
		if got := templateKeyUsage(c.ku, c.algs); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}

// Every template write path stores what issuance will actually put in the
// certificate, and templates saved earlier read back the same way.
func TestTemplateWritePathsNormaliseKeyUsage(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "templates.json")
	old := []TemplateItem{{ID: "old-ec", Name: "old-ec", KeyUsage: []string{"digitalSignature", "keyEncipherment"}, AllowedAlgorithms: []string{"ECDSA"}}}
	body, _ := json.Marshal(old)
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	p := &fileTemplateProvider{filePath: path}
	if got, ok, _ := p.GetTemplate(ctx, "old-ec"); !ok || !reflect.DeepEqual(got.KeyUsage, []string{"digitalSignature"}) {
		t.Fatalf("stored ECDSA template reads back %v", got.KeyUsage)
	}

	req := TemplateUpsertRequest{Name: "acme-ec", DisplayName: "ACME EC", KeyUsage: []string{"digitalSignature", "keyEncipherment"}, ExtendedKeyUsage: []string{"serverAuth"}, AllowedAlgorithms: []string{"ECDSA-P256"}, ValidityPeriod: "90d", Active: true}
	created, err := p.CreateTemplate(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(created.KeyUsage, []string{"digitalSignature"}) {
		t.Errorf("create kept %v", created.KeyUsage)
	}

	req.AllowedAlgorithms = []string{"ECDSA-P256", "RSA-2048"}
	replaced, err := p.ReplaceTemplate(ctx, created.ID, req, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(replaced.KeyUsage, []string{"digitalSignature", "keyEncipherment"}) {
		t.Errorf("replace with RSA allowed = %v, want keyEncipherment kept", replaced.KeyUsage)
	}

	ecOnly := []string{"ECDSA-P384"}
	patched, err := p.PatchTemplate(ctx, created.ID, TemplatePatchRequest{AllowedAlgorithms: &ecOnly})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(patched.KeyUsage, []string{"digitalSignature"}) {
		t.Errorf("patch to ECDSA-only kept %v", patched.KeyUsage)
	}
}
