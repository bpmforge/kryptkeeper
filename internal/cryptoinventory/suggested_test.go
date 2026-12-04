// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory_test

import (
	"testing"

	"kryptkeeper/internal/cryptoinventory"
	inva "kryptkeeper/internal/cryptoinventory/aws"
	invaz "kryptkeeper/internal/cryptoinventory/azure"
	invg "kryptkeeper/internal/cryptoinventory/gcp"
	"kryptkeeper/internal/cryptopolicy"
)

// The subtype strings in suggested.go are literals; the collectors' constants
// decide what an asset carries, so pin them.
func TestSuggestedSubtypeLiteralsMatchCollectors(t *testing.T) {
	cases := []struct {
		provider, subtype, typ string
		asset                  cryptoinventory.Asset
	}{
		{cryptoinventory.ProviderAWS, inva.SubtypeKey, cryptoinventory.ActionEnableRotation, cryptoinventory.Asset{Kind: cryptoinventory.KindKey, Custody: cryptoinventory.CustodyCustomerManaged, NativeID: "k"}},
		{cryptoinventory.ProviderGCP, invg.SubtypeKey, cryptoinventory.ActionEnableRotation, cryptoinventory.Asset{Kind: cryptoinventory.KindKey, Custody: cryptoinventory.CustodyCustomerManaged, NativeID: "k"}},
		{cryptoinventory.ProviderAzure, invaz.SubtypeKey, cryptoinventory.ActionEnableRotation, cryptoinventory.Asset{Kind: cryptoinventory.KindKey, Custody: cryptoinventory.CustodyCustomerManaged, NativeID: "k"}},
		{cryptoinventory.ProviderAWS, inva.SubtypeBucket, cryptoinventory.ActionDefaultEncryption, cryptoinventory.Asset{Kind: cryptoinventory.KindResource, Name: "b"}},
		{cryptoinventory.ProviderGCP, invg.SubtypeBucket, cryptoinventory.ActionDefaultEncryption, cryptoinventory.Asset{Kind: cryptoinventory.KindResource, Name: "b"}},
	}
	for _, c := range cases {
		c.asset.Subtype, c.asset.CurrentlyActive = c.subtype, true
		if _, ok := cryptoinventory.ActionResourceID(c.asset, c.provider, c.typ); !ok {
			t.Errorf("%s %s: %s does not apply; the subtype literal drifted from the collector", c.provider, c.subtype, c.typ)
		}
	}
}

func suggestKey(mut func(*cryptoinventory.Asset)) cryptoinventory.Asset {
	off := false
	a := cryptoinventory.Asset{ID: "a-key", SourceID: "src-1", Kind: cryptoinventory.KindKey, Subtype: inva.SubtypeKey,
		NativeID: "arn:aws:kms:eu-west-1:111122223333:key/abc", Name: "app", Custody: cryptoinventory.CustodyCustomerManaged,
		State: "Enabled", RotationEnabled: &off, CurrentlyActive: true, Attributes: cryptoinventory.Attributes{}}
	if mut != nil {
		mut(&a)
	}
	return a
}

func suggestBucket(mut func(*cryptoinventory.Asset)) cryptoinventory.Asset {
	a := cryptoinventory.Asset{ID: "a-bkt", SourceID: "src-1", Kind: cryptoinventory.KindResource, Subtype: inva.SubtypeBucket,
		NativeID: "arn:aws:s3:::logs", Name: "logs", Encryption: cryptoinventory.EncryptionNone, CurrentlyActive: true,
		Attributes: cryptoinventory.Attributes{}}
	if mut != nil {
		mut(&a)
	}
	return a
}

func TestSuggestedActionsTable(t *testing.T) {
	settings := cryptopolicy.DefaultSettings()
	settings.RequireCustomerManagedKeys = true
	settings.MaxRotationDays = 365
	days := 730
	cases := []struct {
		name     string
		asset    cryptoinventory.Asset
		provider string
		want     []string // action types
		wantID   string
	}{
		{"aws key rotation off", suggestKey(nil), "aws", []string{cryptoinventory.ActionEnableRotation}, "arn:aws:kms:eu-west-1:111122223333:key/abc"},
		{"key rotation period too long", suggestKey(func(a *cryptoinventory.Asset) { on := true; a.RotationEnabled, a.RotationDays = &on, &days }), "aws", []string{cryptoinventory.ActionEnableRotation}, "arn:aws:kms:eu-west-1:111122223333:key/abc"},
		{"gcp key", suggestKey(func(a *cryptoinventory.Asset) {
			a.Subtype, a.NativeID = invg.SubtypeKey, "projects/p/locations/l/keyRings/r/cryptoKeys/k"
		}), "gcp", []string{cryptoinventory.ActionEnableRotation}, "projects/p/locations/l/keyRings/r/cryptoKeys/k"},
		{"azure key", suggestKey(func(a *cryptoinventory.Asset) { a.Subtype = invaz.SubtypeKey }), "azure", []string{cryptoinventory.ActionEnableRotation}, "arn:aws:kms:eu-west-1:111122223333:key/abc"},
		{"aws bucket unencrypted", suggestBucket(nil), "aws", []string{cryptoinventory.ActionDefaultEncryption}, "logs"},
		{"aws bucket provider key", suggestBucket(func(a *cryptoinventory.Asset) {
			a.Encryption, a.Custody = cryptoinventory.EncryptionProviderDefault, cryptoinventory.CustodyProviderManaged
		}), "aws", []string{cryptoinventory.ActionDefaultEncryption}, "logs"},
		{"gcp bucket", suggestBucket(func(a *cryptoinventory.Asset) { a.Subtype = invg.SubtypeBucket }), "gcp", []string{cryptoinventory.ActionDefaultEncryption}, "logs"},
		{"azure storage account has no executor", suggestBucket(func(a *cryptoinventory.Asset) { a.Subtype = invaz.SubtypeStorageAccount }), "azure", nil, ""},
		{"vault transit key has no executor", suggestKey(func(a *cryptoinventory.Asset) { a.Subtype = cryptoinventory.SubtypeVaultTransitKey }), "vault", nil, ""},
		{"provider managed key", suggestKey(func(a *cryptoinventory.Asset) { a.Custody = cryptoinventory.CustodyProviderManaged }), "aws", nil, ""},
		{"retired asset", suggestKey(func(a *cryptoinventory.Asset) { a.CurrentlyActive = false }), "aws", nil, ""},
		{"key of the wrong provider", suggestKey(nil), "gcp", nil, ""},
		{"healthy key", suggestKey(func(a *cryptoinventory.Asset) { on := true; a.RotationEnabled = &on }), "aws", nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx := cryptoinventory.EvalContext{Now: evalNow, Settings: settings, Protected: map[string]int{}}
			found := cryptoinventory.Evaluate(c.asset, ctx)
			got := cryptoinventory.SuggestedActions(c.asset, c.provider, found)
			if len(got) != len(c.want) {
				t.Fatalf("got %+v, want types %v (findings %+v)", got, c.want, found)
			}
			for i, s := range got {
				if s.Type != c.want[i] || s.ResourceID != c.wantID || s.AssetID != c.asset.ID || s.SourceID != "src-1" || s.Rationale == "" || s.FindingCode == "" {
					t.Errorf("suggestion %d = %+v", i, s)
				}
			}
		})
	}
}

func TestSuggestedActionsIgnoreOtherAssetsAndDedupe(t *testing.T) {
	k := suggestKey(nil)
	findings := []cryptoinventory.Finding{
		{Code: cryptoinventory.FindingKeyRotationDisabled, AssetID: "someone-else", Message: "x"},
		{Code: cryptoinventory.FindingKeyRotationDisabled, AssetID: k.ID, Message: "first"},
		{Code: cryptoinventory.FindingKeyRotationOverdue, AssetID: k.ID, Message: "second"},
		{Code: cryptoinventory.FindingKeyPendingDeletion, AssetID: k.ID, Message: "no fix exists"},
	}
	got := cryptoinventory.SuggestedActions(k, "aws", findings)
	if len(got) != 1 || got[0].Rationale != "first" {
		t.Fatalf("got %+v; want one suggestion from the first finding", got)
	}
	// No rotate_now, ever, in 1.8.
	for _, code := range cryptoinventory.FindingCodes {
		for _, s := range cryptoinventory.SuggestedActions(k, "aws", []cryptoinventory.Finding{{Code: code, AssetID: k.ID}}) {
			if s.Type != cryptoinventory.ActionEnableRotation && s.Type != cryptoinventory.ActionDefaultEncryption {
				t.Errorf("%s suggests %s", code, s.Type)
			}
		}
	}
}
