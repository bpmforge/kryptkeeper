// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"slices"
	"strings"
	"time"

	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/hostcrypto"
)

// Host encryption finding codes (W44-10, D-365). Key file and keystore codes
// (keyfile.*, keystore.*) are raised on target_file rows, not here.
const (
	FindingDiskUnencrypted        = "disk.unencrypted"
	FindingDiskSuspended          = "disk.encryption_suspended"
	FindingDiskSwapUnencrypted    = "disk.swap_unencrypted"
	FindingDiskWeakCipher         = "disk.weak_cipher"
	FindingDiskWeakKDF            = "disk.weak_kdf"
	FindingDiskTPMOnly            = "disk.tpm_only_unlock"
	FindingDiskHardwareEncryption = "disk.hardware_encryption"
	FindingDBUnencrypted          = "db.unencrypted_at_rest"
	FindingDBKeyOnSameHost        = "db.key_on_same_host"
	FindingDBPartialEncryption    = "db.partial_encryption"
	FindingK8sSecretsNotEncrypted = "k8s.secrets_not_encrypted"
	FindingK8sLocalKeyProvider    = "k8s.local_key_provider"
	FindingK8sAESCBCProvider      = "k8s.aescbc_provider"
	FindingK8sKMSV1               = "k8s.kms_v1"
	FindingK8sConfigExposed       = "k8s.encryption_config_exposed"
	FindingVaultSingleUnsealShare = "vault.single_unseal_share"
	FindingVaultMemoryStorage     = "vault.memory_storage"
	FindingVaultAuditDisabled     = "vault.audit_disabled"
	FindingVaultKeyringStale      = "vault.keyring_not_rotated"
	FindingVaultSealed            = "vault.sealed"
	FindingKeyExportable          = "key.exportable"
	FindingSecretNoExpiry         = "secret.no_expiry"
)

// HostEncryptionFindingCodes lists the codes this file raises.
var HostEncryptionFindingCodes = []string{
	FindingDiskUnencrypted, FindingDiskSuspended, FindingDiskSwapUnencrypted, FindingDiskWeakCipher, FindingDiskWeakKDF,
	FindingDiskTPMOnly, FindingDiskHardwareEncryption, FindingDBUnencrypted, FindingDBKeyOnSameHost, FindingDBPartialEncryption,
	FindingK8sSecretsNotEncrypted, FindingK8sLocalKeyProvider, FindingK8sAESCBCProvider, FindingK8sKMSV1, FindingK8sConfigExposed,
	FindingVaultSingleUnsealShare, FindingVaultMemoryStorage, FindingVaultAuditDisabled, FindingVaultKeyringStale,
	FindingVaultSealed, FindingKeyExportable, FindingSecretNoExpiry,
}

// Subtypes the host encryption findings read. The host and vault collectors
// own the spellings; tests pin these to them (this package cannot import
// them, they import this one).
const (
	SubtypeHostVolume      = "host-volume"
	SubtypeHostSwap        = "host-swap"
	SubtypeLUKSVolumeKey   = "luks-volume-key"
	SubtypeBitLockerFVEK   = "bitlocker-fvek"
	SubtypeK8sClusterAsset = "k8s-cluster"
	SubtypeVaultServer     = "vault-server"
	SubtypeVaultTransitKey = "vault-transit-key"
	SubtypeAzureKVSecret   = "azure-keyvault-secret"
	subtypeDBPrefix        = "db-"
)

const (
	encryptionHostFDE = hostcrypto.EncHostFDE
	encryptionNative  = "native"
)

func isDBSubtype(s string) bool { return strings.HasPrefix(s, subtypeDBPrefix) }

// hostResource reports whether a protected_resource is one of the W44 assets
// whose "none" encryption is judged by its own rule (D-365). The generic
// resource.unencrypted must not fire on it too: one finding per problem, and
// a boot or removable volume with no encryption is not a finding at all.
func hostResource(a Asset) bool {
	switch a.Subtype {
	case SubtypeHostVolume, SubtypeHostSwap, SubtypeK8sClusterAsset:
		return true
	}
	return isDBSubtype(a.Subtype)
}

// HostEncryptedSources returns the sources that hold at least one local os or
// data volume under host full-disk encryption. disk.swap_unencrypted needs
// it because a swap asset cannot see its sibling volumes; the finding is
// raised only on a host that has shown it encrypts something. The caller that
// evaluates a batch of assets passes it as EvalContext.HostEncrypted.
func HostEncryptedSources(assets []Asset) map[string]bool {
	out := map[string]bool{}
	for _, a := range assets {
		if a.CurrentlyActive && a.Subtype == SubtypeHostVolume && a.Encryption == encryptionHostFDE && judgedVolume(a) {
			out[a.SourceID] = true
		}
	}
	return out
}

// judgedVolume is true for the volumes disk.* findings judge: local os and
// data volumes. Boot, removable and network volumes are listed, never judged.
func judgedVolume(a Asset) bool {
	if attrBool(a, "not_local") {
		return false
	}
	role := attrString(a, "role")
	return role == hostcrypto.RoleOS || role == hostcrypto.RoleData
}

func attrStrings(a Asset, name string) []string {
	switch v := a.Attributes[name].(type) {
	case []string:
		return v
	case []any:
		out := make([]string, 0, len(v))
		for _, e := range v {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// evaluateHostResource judges a W44 volume, swap, database or cluster.
func evaluateHostResource(a Asset, ctx EvalContext, raise func(code, message string)) {
	switch {
	case a.Subtype == SubtypeHostVolume:
		evaluateVolume(a, raise)
	case a.Subtype == SubtypeHostSwap:
		if a.Encryption == EncryptionNone && attrString(a, "kind") != hostcrypto.SwapZram && ctx.HostEncrypted[a.SourceID] {
			raise(FindingDiskSwapUnencrypted, "Swap is not encrypted on a host that encrypts its volumes; memory contents, including keys, can reach the disk in the clear.")
		}
	case isDBSubtype(a.Subtype):
		evaluateDatabase(a, raise)
	case a.Subtype == SubtypeK8sClusterAsset:
		evaluateCluster(a, raise)
	}
}

func evaluateVolume(a Asset, raise func(code, message string)) {
	if !judgedVolume(a) {
		return
	}
	if a.Encryption == EncryptionNone {
		raise(FindingDiskUnencrypted, "A local "+attrString(a, "role")+" volume has no encryption layer; whoever holds the disk reads it.")
	}
	converting := slices.Contains([]string{hostcrypto.ConvEncrypting, hostcrypto.ConvDecrypting,
		hostcrypto.ConvEncryptionPaused, hostcrypto.ConvDecryptionPaused}, attrString(a, "conversion_state"))
	if on := attrBoolPtr(a, "protection_on"); (a.Encryption == encryptionHostFDE && on != nil && !*on) || converting {
		raise(FindingDiskSuspended, "Volume protection is suspended or the volume is still converting; the key is available in the clear until it resumes.")
	}
}

// evaluateDiskKey judges the cipher, key derivation and unlock methods of a
// volume key asset. They sit on the key because that is where the header
// facts are kept, and one key can protect several volumes.
func evaluateDiskKey(a Asset, ctx EvalContext, profile cryptopolicy.Profile, raise func(code, message string)) {
	if why := profile.DiskCipherWeakness(a.Algorithm, a.StrengthBits, ctx.Now); why != "" {
		raise(FindingDiskWeakCipher, "The disk cipher is weak under the "+profile.Name()+" profile: "+why+".")
	}
	if a.Subtype == SubtypeBitLockerFVEK && strings.EqualFold(a.Algorithm, "hardware") {
		raise(FindingDiskHardwareEncryption, "The drive's own hardware encryption protects this volume; its quality cannot be judged from the host.")
	}
	if a.Subtype == SubtypeLUKSVolumeKey {
		pbkdf2, _ := attrInt(a, "kdf_pbkdf2_slots")
		argon, hasArgon := attrInt(a, "kdf_argon2_min_memory_kib")
		switch {
		case attrString(a, "format") == hostcrypto.LayerLUKS1:
			raise(FindingDiskWeakKDF, "LUKS1 derives its keys with PBKDF2, which is cheap to guess against offline.")
		case pbkdf2 > 0:
			raise(FindingDiskWeakKDF, "A LUKS2 key slot uses PBKDF2, which is cheap to guess against offline.")
		case hasArgon && cryptopolicy.Argon2BelowFloor(argon, ctx.Settings.DiskMinArgon2MiB):
			raise(FindingDiskWeakKDF, "A key slot's Argon2 memory is under the policy minimum.")
		}
	}
	if cryptopolicy.TPMOnlyUnlock(attrStrings(a, "unlock")) {
		raise(FindingDiskTPMOnly, "The only unlock method besides a recovery key is a TPM with no PIN; a stolen powered-off device unlocks itself.")
	}
}

func evaluateDatabase(a Asset, raise func(code, message string)) {
	native := attrString(a, "native_encryption")
	// Only "off" is a fact: unknown (SQL Server TDE, a failed read) never
	// raises, and an unjoined volume has no volume_encryption at all.
	if native == hostcrypto.NativeOff && attrString(a, "volume_encryption") == EncryptionNone {
		raise(FindingDBUnencrypted, "The database has no native encryption and its data directory is on an unencrypted volume.")
	}
	if native != hostcrypto.NativeOn && native != hostcrypto.NativePartial {
		return
	}
	if attrString(a, "key_manager") == hostcrypto.KeyMgrFileOnHost {
		raise(FindingDBKeyOnSameHost, "The encryption key is a file on the same host as the data it protects.")
	}
	if native == hostcrypto.NativePartial || len(attrStrings(a, "unencrypted")) > 0 {
		raise(FindingDBPartialEncryption, "Native encryption is on, but parts of the database (logs or tables) are not covered.")
	}
}

// secretsRuleProviders returns the providers ("type" or "type/apiVersion",
// without key counts) of every rule that names secrets, in order, and whether
// any rule names a wildcard resource. ok is false when the rules were dropped
// to fit the attribute cap, so nothing can be said from them.
func secretsRuleProviders(a Asset) (provs []string, wildcard, ok bool) {
	if attrBool(a, "attributes_trimmed") {
		return nil, false, false
	}
	for _, r := range attrStrings(a, "rules") {
		res, rest, _ := strings.Cut(strings.TrimPrefix(r, "resources="), ";providers=")
		names := strings.Split(res, ",")
		if slices.ContainsFunc(names, func(n string) bool { return strings.Contains(n, "*") }) {
			wildcard = true
		}
		if !slices.Contains(names, "secrets") {
			continue
		}
		for p := range strings.SplitSeq(rest, ",") {
			p, _, _ = strings.Cut(p, "#")
			if p != "" {
				provs = append(provs, p)
			}
		}
	}
	return provs, wildcard, true
}

func evaluateCluster(a Asset, raise func(code, message string)) {
	if attrBool(a, "managed") {
		// "provider_default" (EKS envelope encryption with an AWS-owned key),
		// "kms" and "unknown" raise nothing: only a provider that says the
		// protection is off does.
		if attrString(a, "secrets_encryption") == "off" {
			raise(FindingK8sSecretsNotEncrypted, "The managed cluster stores Kubernetes Secrets without encryption.")
		}
		return
	}
	first := attrString(a, "secrets_first_provider")
	covered := attrBool(a, "secrets_covered")
	found := attrBool(a, "found")
	plain := a.Encryption == EncryptionNone
	if !plain && found && !covered {
		// A config that never names secrets leaves them in plain text, unless
		// a wildcard rule covers them or the rules are not known.
		_, wildcard, ok := secretsRuleProviders(a)
		plain = ok && !wildcard
	}
	if plain {
		raise(FindingK8sSecretsNotEncrypted, "The API server stores Kubernetes Secrets in etcd in plain text.")
	}
	if covered {
		switch first {
		case hostcrypto.K8sAESCBC, hostcrypto.K8sAESGCM, hostcrypto.K8sSecretbox:
			raise(FindingK8sLocalKeyProvider, "The first provider keeps its key in a file on the control plane next to etcd's data; use a KMS plugin.")
		}
		if first == hostcrypto.K8sAESCBC {
			raise(FindingK8sAESCBCProvider, "aescbc is first; the Kubernetes documentation no longer recommends it.")
		}
		provs, _, ok := secretsRuleProviders(a)
		if (ok && slices.Contains(provs, hostcrypto.K8sKMS+"/v1")) || (!ok && first == hostcrypto.K8sKMS && attrString(a, "secrets_first_api_version") == "v1") {
			raise(FindingK8sKMSV1, "A kms provider uses apiVersion v1, deprecated since Kubernetes 1.28.")
		}
	}
	if found && cryptopolicy.ModeGrantsGroupOrOtherRead(attrString(a, "mode")) {
		raise(FindingK8sConfigExposed, "The encryption config file, which holds the keys, is readable by users other than its owner.")
	}
}

func evaluateVaultServer(a Asset, ctx EvalContext, raise func(code, message string)) {
	if attrString(a, "seal_type") == "shamir" {
		if n, ok := attrInt(a, "seal_threshold"); ok && n == 1 {
			raise(FindingVaultSingleUnsealShare, "The Shamir seal needs one share to unseal; one holder can open the vault alone.")
		}
	}
	if attrString(a, "storage_type") == "inmem" {
		raise(FindingVaultMemoryStorage, "The server stores its data in memory (dev mode); nothing survives a restart and it is not for production.")
	}
	if n, ok := attrInt(a, "audit_devices"); ok && n == 0 && !slices.Contains(attrStrings(a, "unreadable"), "audit") {
		raise(FindingVaultAuditDisabled, "No audit device is enabled; requests are not logged.")
	}
	if on := attrBoolPtr(a, "keyring_auto_rotate"); on != nil && !*on && ctx.Settings.VaultKeyringMaxAgeDays > 0 {
		if at, ok := attrTime(a, "keyring_installed_at"); ok && ctx.Now.Sub(at) > time.Duration(ctx.Settings.VaultKeyringMaxAgeDays)*24*time.Hour {
			raise(FindingVaultKeyringStale, "The encryption keyring is older than the policy allows and automatic rotation is off.")
		}
	}
	if attrBool(a, "sealed") {
		raise(FindingVaultSealed, "The server is sealed; it serves nothing until it is unsealed.")
	}
}

func evaluateTransitKey(a Asset, raise func(code, message string)) {
	if attrBool(a, "exportable") || attrBool(a, "allow_plaintext_backup") {
		raise(FindingKeyExportable, "The transit key can be exported or backed up in plain text, so its material can leave the server.")
	}
}

// evaluateExpiry raises secret.no_expiry for an Azure Key Vault secret when
// the tenant requires one. A disabled secret and a secret a certificate
// manages (its lifetime follows the certificate) are left alone.
func evaluateExpiry(a Asset, ctx EvalContext, raise func(code, message string)) {
	if a.Subtype != SubtypeAzureKVSecret || !ctx.Settings.SecretRequireExpiry || attrBool(a, "managed") || stateIs(a.State, "disabled") {
		return
	}
	if _, ok := attrTime(a, "expires_at"); !ok {
		raise(FindingSecretNoExpiry, "The secret has no expiry date; policy requires one.")
	}
}
