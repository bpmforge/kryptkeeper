// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"slices"
	"strings"
	"time"

	"kryptkeeper/internal/cryptopolicy"
)

// TargetType is the finding and exception target type of a crypto asset.
const TargetType = "crypto_asset"

// Finding codes (D-338).
const (
	FindingKeyRotationDisabled    = "key.rotation_disabled"
	FindingKeyRotationOverdue     = "key.rotation_overdue"
	FindingKeyStrengthBelowPolicy = "key.strength_below_policy"
	FindingKeyQuantumVulnerable   = "key.quantum_vulnerable"
	FindingKeyPolicyAnyPrincipal  = "key.policy_any_principal"
	FindingKeyPendingDeletion     = "key.pending_deletion_in_use"
	FindingKeyImportExpiring      = "key.imported_material_expiring"
	FindingKeyNotVisible          = "key.not_visible"
	FindingResourceUnencrypted    = "resource.unencrypted"
	FindingResourceProviderKey    = "resource.provider_managed_key"
	FindingSecretRotationDisabled = "secret.rotation_disabled"
	FindingSecretRotationStuck    = "secret.rotation_stuck"
	FindingSecretStale            = "secret.stale"
)

// Code finding codes (W42, D-346): what a code scan raises on a code_usage
// asset. The scanner picks the rule's severity for each finding; the values in
// severities are the defaults and the fallback.
const (
	CodeBrokenHash           = "code.broken_hash"
	CodeBrokenCipher         = "code.broken_cipher"
	CodeInsecureMode         = "code.insecure_mode"
	CodeStaticIV             = "code.static_iv"
	CodeKeyBelowPolicy       = "code.key_below_policy"
	CodeWeakKDF              = "code.weak_kdf"
	CodeInsecureRandom       = "code.insecure_random"
	CodeTLSVerifyDisabled    = "code.tls_verify_disabled"
	CodeTLSOldVersion        = "code.tls_old_version"
	CodeHardcodedKey         = "code.hardcoded_key"
	CodeHomemadeCrypto       = "code.homemade_crypto"
	CodeWrapperBypass        = "code.wrapper_bypass"
	CodeQuantumVulnerable    = "code.quantum_vulnerable"
	CodePrivateKeyCommitted  = "code.private_key_committed"
	CodeDependencyDeprecated = "code.dependency_deprecated"
	CodeDependencyNoPQCPath  = "code.dependency_no_pqc_path"
	CodeSuppressionNoReason  = "code.suppression_without_reason"
)

// CodeFindingCodes lists every code a code scan can raise.
var CodeFindingCodes = []string{
	CodeBrokenHash, CodeBrokenCipher, CodeInsecureMode, CodeStaticIV, CodeKeyBelowPolicy, CodeWeakKDF,
	CodeInsecureRandom, CodeTLSVerifyDisabled, CodeTLSOldVersion, CodeHardcodedKey, CodeHomemadeCrypto,
	CodeWrapperBypass, CodeQuantumVulnerable, CodePrivateKeyCommitted, CodeDependencyDeprecated,
	CodeDependencyNoPQCPath, CodeSuppressionNoReason,
}

// Bluetooth finding codes (W43, D-354): what an agent host's bond records and
// adapter settings raise on a radio_link asset.
const (
	BTDebugKey               = "bt.debug_key"
	BTDebugKeysEnabled       = "bt.debug_keys_enabled"
	BTLegacyPairing          = "bt.legacy_pairing"
	BTUnauthenticatedPairing = "bt.unauthenticated_pairing"
	BTP192Pairing            = "bt.p192_pairing"
	BTShortLEKey             = "bt.short_le_key"
	BTAdapterMinKeySizeLow   = "bt.adapter_min_key_size_low"
	BTAdapterNoSecureConns   = "bt.adapter_no_secure_connections"
	BTSCOnlyOff              = "bt.sc_only_off"
	BTStaleBond              = "bt.stale_bond"
	BTQuantumVulnerable      = "bt.quantum_vulnerable"
)

// BluetoothFindingCodes lists every code a radio_link asset can raise.
var BluetoothFindingCodes = []string{
	BTDebugKey, BTDebugKeysEnabled, BTLegacyPairing, BTUnauthenticatedPairing, BTP192Pairing, BTShortLEKey,
	BTAdapterMinKeySizeLow, BTAdapterNoSecureConns, BTSCOnlyOff, BTStaleBond, BTQuantumVulnerable,
}

// Severities follow docs/design/FINDING_ECONOMICS.md.
const (
	SeverityCritical = "critical"
	SeverityHigh     = "high"
	SeverityMedium   = "medium"
	SeverityLow      = "low"
	SeverityInfo     = "info"
)

// FindingCodes lists every code, for the API and the documentation.
var FindingCodes = []string{
	FindingKeyRotationDisabled, FindingKeyRotationOverdue, FindingKeyStrengthBelowPolicy, FindingKeyQuantumVulnerable,
	FindingKeyPolicyAnyPrincipal, FindingKeyPendingDeletion, FindingKeyImportExpiring, FindingKeyNotVisible,
	FindingResourceUnencrypted, FindingResourceProviderKey,
	FindingSecretRotationDisabled, FindingSecretRotationStuck, FindingSecretStale,
}

var severities = map[string]string{
	FindingKeyRotationDisabled: SeverityMedium, FindingKeyRotationOverdue: SeverityMedium,
	FindingKeyStrengthBelowPolicy: SeverityHigh, FindingKeyQuantumVulnerable: SeverityInfo,
	FindingKeyPolicyAnyPrincipal: SeverityHigh, FindingKeyPendingDeletion: SeverityCritical,
	FindingKeyImportExpiring: SeverityHigh, FindingKeyNotVisible: SeverityLow,
	FindingResourceUnencrypted: SeverityHigh, FindingResourceProviderKey: SeverityLow,
	FindingSecretRotationDisabled: SeverityMedium, FindingSecretRotationStuck: SeverityHigh, FindingSecretStale: SeverityLow,

	CodeBrokenHash: SeverityHigh, CodeBrokenCipher: SeverityHigh, CodeInsecureMode: SeverityHigh, CodeStaticIV: SeverityHigh,
	CodeKeyBelowPolicy: SeverityHigh, CodeWeakKDF: SeverityMedium, CodeInsecureRandom: SeverityHigh,
	CodeTLSVerifyDisabled: SeverityHigh, CodeTLSOldVersion: SeverityMedium, CodeHardcodedKey: SeverityHigh,
	CodeHomemadeCrypto: SeverityMedium, CodeWrapperBypass: SeverityMedium, CodeQuantumVulnerable: SeverityInfo,
	CodePrivateKeyCommitted: SeverityHigh, CodeDependencyDeprecated: SeverityMedium, CodeDependencyNoPQCPath: SeverityInfo,
	CodeSuppressionNoReason: SeverityMedium,

	BTDebugKey: SeverityCritical, BTDebugKeysEnabled: SeverityHigh, BTLegacyPairing: SeverityHigh,
	BTUnauthenticatedPairing: SeverityMedium, BTP192Pairing: SeverityMedium, BTShortLEKey: SeverityHigh,
	BTAdapterMinKeySizeLow: SeverityMedium, BTAdapterNoSecureConns: SeverityMedium, BTSCOnlyOff: SeverityLow,
	BTStaleBond: SeverityLow, BTQuantumVulnerable: SeverityInfo,

	FindingDiskUnencrypted: SeverityHigh, FindingDiskSuspended: SeverityHigh, FindingDiskSwapUnencrypted: SeverityMedium,
	FindingDiskWeakCipher: SeverityMedium, FindingDiskWeakKDF: SeverityMedium, FindingDiskTPMOnly: SeverityLow,
	FindingDiskHardwareEncryption: SeverityMedium, FindingDBUnencrypted: SeverityHigh, FindingDBKeyOnSameHost: SeverityMedium,
	FindingDBPartialEncryption: SeverityLow, FindingK8sSecretsNotEncrypted: SeverityHigh, FindingK8sLocalKeyProvider: SeverityMedium,
	FindingK8sAESCBCProvider: SeverityLow, FindingK8sKMSV1: SeverityLow, FindingK8sConfigExposed: SeverityHigh,
	FindingVaultSingleUnsealShare: SeverityHigh, FindingVaultMemoryStorage: SeverityHigh, FindingVaultAuditDisabled: SeverityHigh,
	FindingVaultKeyringStale: SeverityMedium, FindingVaultSealed: SeverityInfo, FindingKeyExportable: SeverityMedium,
	FindingSecretNoExpiry: SeverityLow,
}

// SeverityOf is the severity of a finding code, "" for an unknown code.
func SeverityOf(code string) string { return severities[code] }

// ReachesToday reports whether findings of a severity are shown on Today:
// only critical and high (FINDING_ECONOMICS).
func ReachesToday(severity string) bool {
	return severity == SeverityCritical || severity == SeverityHigh
}

// Finding is one raised finding on one asset.
type Finding struct {
	Code     string `json:"code"`
	Severity string `json:"severity"`
	AssetID  string `json:"asset_id"`
	Message  string `json:"message"`
	// Today says the finding is shown on the Today page.
	Today bool `json:"today"`
}

// EvalContext is what a finding needs beyond the asset itself.
type EvalContext struct {
	Now      time.Time
	Settings cryptopolicy.Settings
	// Protected counts the active resources and secrets each key protects,
	// by key asset id.
	Protected map[string]int
	// HostEncrypted names the sources that hold an encrypted os or data
	// volume (HostEncryptedSources); disk.swap_unencrypted needs it because a
	// swap asset cannot see its sibling volumes. Nil means none known.
	HostEncrypted map[string]bool
}

// rotationStuckAfter is how long a rotation may sit staged before it is stuck.
// AWS Secrets Manager rotations finish in minutes; a day is not a slow one.
const rotationStuckAfter = 24 * time.Hour

func attrBool(a Asset, name string) bool {
	v, _ := a.Attributes[name].(bool)
	return v
}

func attrTime(a Asset, name string) (time.Time, bool) {
	s, _ := a.Attributes[name].(string)
	t, err := time.Parse(time.RFC3339, s)
	return t, err == nil
}

func stateIs(state string, wanted ...string) bool {
	norm := strings.ToLower(strings.NewReplacer("_", "", "-", "", " ", "").Replace(state))
	return slices.Contains(wanted, norm)
}

func wrapsKeys(usage string) bool {
	u := strings.ToUpper(usage)
	return strings.Contains(u, "ENCRYPT") || strings.Contains(u, "DECRYPT") || strings.Contains(u, "AGREE") || strings.Contains(u, "WRAP")
}

// Evaluate returns the findings an asset raises now. A finding clears when the
// fact that raised it changes, because nothing here is remembered: raising and
// clearing are the same pure function of the stored facts.
func Evaluate(a Asset, ctx EvalContext) []Finding {
	if !a.CurrentlyActive {
		return nil
	}
	var out []Finding
	raise := func(code, message string) {
		sev := SeverityOf(code)
		out = append(out, Finding{Code: code, Severity: sev, AssetID: a.ID, Message: message, Today: ReachesToday(sev)})
	}
	profile, ok := cryptopolicy.ProfileByName(ctx.Settings.Profile)
	if !ok {
		profile = cryptopolicy.Default()
	}
	switch a.Kind {
	case KindCodeUsage:
		out = append(out, evaluateCodeUsage(a)...)
	case KindRadioLink:
		evaluateRadioLink(a, ctx, raise)
	case KindKey:
		evaluateKey(a, ctx, profile, raise)
		switch a.Subtype {
		case SubtypeLUKSVolumeKey, SubtypeBitLockerFVEK:
			evaluateDiskKey(a, ctx, profile, raise)
		case SubtypeVaultTransitKey:
			evaluateTransitKey(a, raise)
		}
	case KindResource:
		switch a.Subtype {
		case SubtypeVaultServer:
			evaluateVaultServer(a, ctx, raise)
		default:
			if hostResource(a) {
				evaluateHostResource(a, ctx, raise)
			}
		}
		switch a.Encryption {
		case EncryptionNone:
			if !hostResource(a) {
				raise(FindingResourceUnencrypted, "Encryption at rest is off.")
			}
		case EncryptionProviderDefault, EncryptionKMS, EncryptionDSSE:
			if ctx.Settings.RequireCustomerManagedKeys && a.Custody != CustodyCustomerManaged && a.Custody != CustodyImported &&
				a.Custody != CustodyHSM && a.Custody != CustodyExternal {
				raise(FindingResourceProviderKey, "Encrypted with a key the provider owns or manages; policy asks for a customer-managed key.")
			}
		}
	case KindSecret:
		evaluateSecret(a, ctx, raise)
		evaluateExpiry(a, ctx, raise)
		if ctx.Settings.RequireCustomerManagedKeys && a.Custody != CustodyCustomerManaged && a.Custody != CustodyImported &&
			a.Custody != CustodyHSM && a.Custody != CustodyExternal && a.Encryption != EncryptionUnknown && a.Encryption != "" {
			raise(FindingResourceProviderKey, "Encrypted with a key the provider owns or manages; policy asks for a customer-managed key.")
		}
	}
	return out
}

// evaluateCodeUsage raises the finding code the scan stored on the asset. The
// scan's own severity stands when it is a known one, so a key under a test path
// stays low and a key that matches a certificate stays critical. A suppressed
// usage stays listed and raises nothing; a code this hub does not know raises
// nothing either, so an upload cannot invent finding codes.
func evaluateCodeUsage(a Asset) []Finding {
	if attrBool(a, "suppressed") {
		return nil
	}
	code, _ := a.Attributes["finding_code"].(string)
	def := SeverityOf(code)
	if def == "" || !slices.Contains(CodeFindingCodes, code) {
		return nil
	}
	sev, _ := a.Attributes["severity"].(string)
	if !slices.Contains([]string{SeverityCritical, SeverityHigh, SeverityMedium, SeverityLow, SeverityInfo}, sev) {
		sev = def
	}
	msg := "Found in code at " + a.Name + "."
	if code == CodePrivateKeyCommitted && attrString(a, "key_match") == KeyMatched {
		msg = "A private key committed at " + a.Name + " matches a certificate in the inventory."
	}
	return []Finding{{Code: code, Severity: sev, AssetID: a.ID, Message: msg, Today: ReachesToday(sev)}}
}

func attrString(a Asset, name string) string {
	v, _ := a.Attributes[name].(string)
	return v
}

func evaluateKey(a Asset, ctx EvalContext, profile cryptopolicy.Profile, raise func(code, message string)) {
	if a.State == StateNotVisible {
		if ctx.Protected[a.ID] > 0 {
			raise(FindingKeyNotVisible, "A resource is protected by a key this source cannot describe.")
		}
		return
	}
	disabled := stateIs(a.State, "pendingdeletion", "pendingreplicadeletion", "destroyscheduled", "disabled", "destroyed")
	if disabled && ctx.Protected[a.ID] > 0 {
		raise(FindingKeyPendingDeletion, "The key is disabled or scheduled for deletion and still protects active resources.")
	}
	if a.Custody == CustodyCustomerManaged && a.RotationEnabled != nil && !disabled {
		switch {
		case !*a.RotationEnabled:
			raise(FindingKeyRotationDisabled, "Automatic rotation is off for this customer-managed key.")
		case a.RotationDays != nil && ctx.Settings.MaxRotationDays > 0 && *a.RotationDays > ctx.Settings.MaxRotationDays:
			raise(FindingKeyRotationOverdue, "The rotation period is longer than the policy allows.")
		}
	}
	if attrBool(a, "policy_allows_any_principal") {
		raise(FindingKeyPolicyAnyPrincipal, "The key policy lets any principal use the key.")
	}
	if a.Custody == CustodyImported && !disabled {
		if until, ok := attrTime(a, "valid_to"); ok && ctx.Settings.ImportExpiryWindowDays > 0 &&
			until.Before(ctx.Now.AddDate(0, 0, ctx.Settings.ImportExpiryWindowDays)) {
			raise(FindingKeyImportExpiring, "The imported key material expires within the policy window.")
		}
	}
	if a.Algorithm == "" {
		return
	}
	judged := profile.Evaluate(a.Algorithm, cryptopolicy.Parameters{}, ctx.Now)
	if judged.PublicKey && judged.BelowFloor {
		raise(FindingKeyStrengthBelowPolicy, "The algorithm is below the "+profile.Name()+" profile: "+judged.Reason+".")
	}
	if judged.PublicKey && judged.Quantum == cryptopolicy.Vulnerable && wrapsKeys(a.Usage) {
		raise(FindingKeyQuantumVulnerable, "A quantum computer could break this key, which wraps or agrees keys; plan a move to a post-quantum algorithm.")
	}
}

func evaluateSecret(a Asset, ctx EvalContext, raise func(code, message string)) {
	if _, deleting := attrTime(a, "deletion_date"); deleting {
		return
	}
	// A secret another AWS service manages is rotated by that service.
	managed, _ := a.Attributes["owning_service"].(string)
	if since, ok := attrTime(a, "pending_since"); ok && attrBool(a, "rotation_pending") && ctx.Now.Sub(since) > rotationStuckAfter {
		raise(FindingSecretRotationStuck, "A rotation started and never finished.")
	}
	if managed != "" {
		return
	}
	if a.RotationEnabled != nil && !*a.RotationEnabled {
		raise(FindingSecretRotationDisabled, "No rotation is configured for this secret.")
	}
	if ctx.Settings.SecretMaxAgeDays <= 0 {
		return
	}
	for _, name := range []string{"last_rotated_at", "last_changed_at", "created_at"} {
		if at, ok := attrTime(a, name); ok {
			if ctx.Now.Sub(at) > time.Duration(ctx.Settings.SecretMaxAgeDays)*24*time.Hour {
				raise(FindingSecretStale, "The secret has not been rotated within the policy age.")
			}
			return
		}
	}
}

// ProtectedCounts counts, for each key, the active assets it protects.
func ProtectedCounts(assets []Asset, relations []Relation) map[string]int {
	active := make(map[string]bool, len(assets))
	for _, a := range assets {
		if a.CurrentlyActive {
			active[a.ID] = true
		}
	}
	counts := map[string]int{}
	for _, r := range relations {
		if r.Relation == RelProtects && r.FromType == TypeAsset && r.ToType == TypeAsset && active[r.ToID] {
			counts[r.FromID]++
		}
	}
	return counts
}
