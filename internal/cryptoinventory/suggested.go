// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import "strings"

// W46-04 (D-380): suggested actions. A finding that has a fix maps to an
// acting type by a fixed table, never by a model. Nothing here reads a
// provider, writes anything or holds a credential: the result names the type
// and the resource identifier its executor expects, and the proposals API
// runs the dry run.

// The 1.8 acting types a finding can suggest. cryptoinventory cannot import
// the action engine (it would be a cycle through the collectors), so the
// strings are repeated here and a bootstrap test pins them to the queue's
// constants. crypto.key.rotate_now is not suggested: it does not ship in 1.8.
const (
	ActionEnableRotation    = "crypto.key.enable_rotation"
	ActionDefaultEncryption = "crypto.default_encryption.set"
)

// SuggestedAction is one fix a finding offers for one resource.
type SuggestedAction struct {
	// Type is the acting type to propose.
	Type string `json:"type"`
	// AssetID is the inventory asset the finding is on.
	AssetID string `json:"asset_id"`
	// SourceID is the source that lists the resource.
	SourceID string `json:"source_id"`
	// ResourceID is the identifier the executor's Plan expects: a key ARN,
	// key name or key id for a key, a bucket name for a bucket.
	ResourceID string `json:"resource_id"`
	// FindingCode and Rationale say why; the rationale is the finding's own
	// message.
	FindingCode string `json:"finding_code"`
	Rationale   string `json:"rationale"`
}

// suggestionByFinding is the whole mapping from a finding code to an acting
// type. A finding code not listed has no suggested action.
var suggestionByFinding = map[string]string{
	FindingKeyRotationDisabled: ActionEnableRotation,
	FindingKeyRotationOverdue:  ActionEnableRotation,
	FindingResourceUnencrypted: ActionDefaultEncryption,
	FindingResourceProviderKey: ActionDefaultEncryption,
}

// ActionResourceID reports whether an acting type applies to an asset of a
// source's provider and, if so, the identifier its executor takes. It is
// false for every provider, subtype or custody the 1.8 executors do not
// handle (Vault transit keys, Azure storage accounts, a key the provider
// manages, a retired asset).
func ActionResourceID(a Asset, provider, actionType string) (string, bool) {
	if !a.CurrentlyActive {
		return "", false
	}
	switch actionType {
	case ActionEnableRotation:
		if a.Kind != KindKey || a.Custody != CustodyCustomerManaged || a.State == StateNotVisible || a.NativeID == "" {
			return "", false
		}
		switch provider + "/" + a.Subtype {
		case ProviderAWS + "/aws-kms-key", ProviderGCP + "/gcp-kms-key", ProviderAzure + "/azure-keyvault-key":
			return a.NativeID, true
		}
	case ActionDefaultEncryption:
		if a.Kind != KindResource || strings.TrimSpace(a.Name) == "" {
			return "", false
		}
		switch provider + "/" + a.Subtype {
		case ProviderAWS + "/s3-bucket", ProviderGCP + "/gcp-storage-bucket":
			// Both executors take the bucket's name, not its ARN or resource path.
			return a.Name, true
		}
	}
	return "", false
}

// SuggestedActions maps the findings raised on one asset to the fixes the
// 1.8 executors can make. Findings of other assets are ignored. The result is
// ordered as the findings are and holds at most one entry per type, from the
// first finding that suggests it. It has no side effects.
func SuggestedActions(a Asset, provider string, findings []Finding) []SuggestedAction {
	var out []SuggestedAction
	seen := map[string]bool{}
	for _, f := range findings {
		if f.AssetID != a.ID {
			continue
		}
		t, ok := suggestionByFinding[f.Code]
		if !ok || seen[t] {
			continue
		}
		id, ok := ActionResourceID(a, provider, t)
		if !ok {
			continue
		}
		seen[t] = true
		out = append(out, SuggestedAction{
			Type: t, AssetID: a.ID, SourceID: a.SourceID, ResourceID: id,
			FindingCode: f.Code, Rationale: f.Message,
		})
	}
	return out
}
