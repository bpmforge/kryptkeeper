// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package hostcrypto reads a host's storage encryption posture (W44, D-363):
// volumes and their encryption layer, swap, the databases the host runs and
// where they keep their data, and a Kubernetes control plane's Secrets
// encryption config. It is a leaf package: the agent (and its root half) fill
// a Report, the agent sends it in its host inventory push, and the hub
// validates and ingests the same type.
//
// The Report has no field that can hold a salt, a digest, a token blob, a
// wrapped or unwrapped key, a recovery password or a Kubernetes encryption
// key. Every reader parses through an allowlist into these types, so a value
// that is not listed has nowhere to go.
package hostcrypto

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Collection status of a Report, and of its root-half pass (HeadersStatus).
// Only StatusOK lets the hub retire assets it no longer sees (D-323): any
// other status retires nothing.
const (
	StatusOK = "ok"
	// StatusPartial: some source could not be read; what was read is sent.
	StatusPartial = "partial"
	// StatusDisabled: the host has not opted in (KRYPTKEEPER_STORAGE_POSTURE).
	StatusDisabled = "disabled"
	// StatusNotPermitted: sudo refused the root half; the sudoers line is missing.
	StatusNotPermitted = "not_permitted"
	// StatusUnsupported: the platform has no reader.
	StatusUnsupported = "unsupported"
	// StatusFailed: the reader ran but returned nothing usable.
	StatusFailed = "failed"
)

// Encryption of a volume or swap, matching crypto_assets.encryption values.
const (
	EncHostFDE = "host_fde"
	EncNone    = "none"
	EncUnknown = "unknown"
)

// Volume roles. Boot, removable and not_local volumes are listed but never
// judged by disk.unencrypted.
const (
	RoleOS        = "os"
	RoleData      = "data"
	RoleBoot      = "boot"
	RoleRemovable = "removable"
	RoleNotLocal  = "not_local"
)

// Encryption layer formats.
const (
	LayerLUKS1         = "luks1"
	LayerLUKS2         = "luks2"
	LayerPlain         = "plain"
	LayerBitLockerLin  = "bitlk"  // BitLocker opened by dm-crypt on Linux
	LayerTCrypt        = "tcrypt" // TrueCrypt / VeraCrypt opened by dm-crypt
	LayerBitLocker     = "bitlocker"
	LayerFileVault     = "filevault"
	LayerAppleHardware = "apple-hardware"
	LayerHardware      = "hardware" // BitLocker eDrive / self-encrypting drive
)

// Unlock methods, normalised across platforms.
const (
	UnlockPassphrase    = "passphrase"
	UnlockTPM           = "tpm"
	UnlockTPMPIN        = "tpm_pin"
	UnlockTPMStartupKey = "tpm_startup_key"
	UnlockTPMPINKey     = "tpm_pin_startup_key"
	UnlockFIDO2         = "fido2"
	UnlockPKCS11        = "pkcs11"
	UnlockNetwork       = "network" // clevis tang, BitLocker network unlock
	UnlockRecoveryKey   = "recovery_key"
	UnlockExternalKey   = "external_key"
	UnlockCertificate   = "certificate"
	UnlockADAccount     = "ad_account"
	UnlockUserPassword  = "user_password" // FileVault: key bound to a user login
	UnlockOther         = "other"
)

// LUKS key derivation functions and token types.
const (
	KDFPBKDF2   = "pbkdf2"
	KDFArgon2i  = "argon2i"
	KDFArgon2id = "argon2id"

	TokenTPM2   = "systemd-tpm2"
	TokenFIDO2  = "systemd-fido2"
	TokenPKCS11 = "systemd-pkcs11"
	TokenClevis = "clevis"
	TokenOther  = "other"
)

// BitLocker conversion states (Win32_EncryptableVolume GetConversionStatus).
const (
	ConvFullyDecrypted   = "fully_decrypted"
	ConvFullyEncrypted   = "fully_encrypted"
	ConvEncrypting       = "encrypting"
	ConvDecrypting       = "decrypting"
	ConvEncryptionPaused = "encryption_paused"
	ConvDecryptionPaused = "decryption_paused"
)

// Swap kinds.
const (
	SwapPartition = "partition"
	SwapFile      = "file"
	SwapZram      = "zram"
)

// Database technologies (subtype db-<tech>), native encryption states and
// key managers.
const (
	DBPostgres = "postgres"
	DBMySQL    = "mysql"
	DBMariaDB  = "mariadb"
	DBMongoDB  = "mongodb"
	DBMSSQL    = "mssql"
	DBRedis    = "redis"

	NativeOn      = "on"
	NativeOff     = "off"
	NativePartial = "partial"
	NativeUnknown = "unknown"

	KeyMgrFileOnHost = "file_on_host"
	KeyMgrKMIP       = "kmip"
	KeyMgrVault      = "vault"
	KeyMgrCloudKMS   = "cloud_kms"
	KeyMgrNone       = "none"
	KeyMgrUnknown    = "unknown"
)

// Kubernetes encryption provider types and config sources.
const (
	K8sIdentity  = "identity"
	K8sAESCBC    = "aescbc"
	K8sAESGCM    = "aesgcm"
	K8sSecretbox = "secretbox"
	K8sKMS       = "kms"

	K8sSourceStaticPod = "static_pod"
	K8sSourceK3s       = "k3s"
	K8sSourceRKE2      = "rke2"
)

// Limits shared by the agent (which caps) and the hub (which refuses).
const (
	MaxVolumes   = 256
	MaxSwaps     = 32
	MaxDatabases = 64
	MaxKeySlots  = 32
	MaxTokens    = 32
	MaxK8sRules  = 32
	MaxK8sProvs  = 16
	maxPathLen   = 1024
	maxShortLen  = 128
)

// Report is one collection run. Pointer fields are nil when unknown: an
// unknown value is never reported as a pass.
type Report struct {
	// Status is the unprivileged pass (mountinfo, sysfs, swaps, BitLocker,
	// FileVault, database configs readable by the agent).
	Status string `json:"status"`
	// HeadersStatus is the root half's pass (LUKS headers, root-only
	// database configs, Kubernetes encryption config); "" on platforms
	// without one.
	HeadersStatus string `json:"headers_status,omitempty"`
	// Detail is a fixed phrase from this package or the agent, never host data.
	Detail      string     `json:"detail,omitempty"`
	CollectedAt string     `json:"collected_at,omitempty"`
	Volumes     []Volume   `json:"volumes,omitempty"`
	Swaps       []Swap     `json:"swaps,omitempty"`
	Databases   []Database `json:"databases,omitempty"`
	// Kubernetes is nil when the host runs no API server the root half found.
	Kubernetes *K8sEncryption `json:"kubernetes,omitempty"`
}

// Volume is one mounted file system (Linux, macOS) or volume (Windows).
type Volume struct {
	// Mount is the mount point, or the drive letter ("C:") on Windows.
	Mount  string `json:"mount"`
	FSType string `json:"fs_type,omitempty"`
	// Device is the kernel name of the top device ("dm-0", "nvme0n1p2",
	// "disk3s1"); never a serial number.
	Device    string `json:"device,omitempty"`
	SizeBytes int64  `json:"size_bytes,omitempty"`
	Role      string `json:"role"`
	// Internal is false for a USB or Thunderbolt disk when the platform says so.
	Internal   *bool  `json:"internal,omitempty"`
	Encryption string `json:"encryption"`
	// UnknownReason is a fixed phrase when Encryption is unknown.
	UnknownReason string `json:"unknown_reason,omitempty"`
	// Layers is the encryption layers in the stack, outermost (closest to the
	// file system) first. Usually zero or one.
	Layers []Layer `json:"layers,omitempty"`
}

// Layer is one encryption layer. Cipher "" or "unknown" means the header was
// not read (no root half) or the format has no readable header.
type Layer struct {
	Format string `json:"format"`
	// UUID is the layer's public identifier: the LUKS UUID, the BitLocker
	// volume's device id, or the APFS volume UUID. It names the volume key
	// asset; it is not a secret.
	UUID string `json:"uuid,omitempty"`
	// Device is the kernel name of the encrypted (lower) device.
	Device string `json:"device,omitempty"`
	// Cipher is "aes-xts-plain64", "aes-cbc-essiv:sha256", "xts-aes-128",
	// "aes-cbc-256-diffuser", "hardware" and so on.
	Cipher  string `json:"cipher,omitempty"`
	KeyBits int    `json:"key_bits,omitempty"`
	// Hash is the LUKS1 header hash (sha1, sha256).
	Hash string `json:"hash,omitempty"`
	// LUKS only.
	SectorSize int       `json:"sector_size,omitempty"`
	KeySlots   []KeySlot `json:"key_slots,omitempty"`
	Tokens     []Token   `json:"tokens,omitempty"`
	Digests    int       `json:"digests,omitempty"`
	// BitLocker only.
	ProtectionOn      *bool  `json:"protection_on,omitempty"`
	ConversionState   string `json:"conversion_state,omitempty"`
	ConversionPercent *int   `json:"conversion_percent,omitempty"`
	Locked            *bool  `json:"locked,omitempty"`
	// FileVault / Apple only.
	FileVaultOn       *bool `json:"filevault_on,omitempty"`
	HardwareEncrypted *bool `json:"hardware_encrypted,omitempty"`
	// Unlock lists the unlock methods (Unlock* constants), deduplicated.
	Unlock []string `json:"unlock,omitempty"`
}

// KeySlot is one active LUKS key slot. No salt, no area offset, no digest.
type KeySlot struct {
	Index   int `json:"index"`
	KeyBits int `json:"key_bits,omitempty"`
	// AreaCipher is the LUKS2 key slot area encryption.
	AreaCipher string `json:"area_cipher,omitempty"`
	KDF        string `json:"kdf"`
	Iterations int    `json:"iterations,omitempty"`
	TimeCost   int    `json:"time_cost,omitempty"`
	MemoryKiB  int    `json:"memory_kib,omitempty"`
	CPUs       int    `json:"cpus,omitempty"`
}

// Token is one LUKS2 token. Never its blob, policy hash, credential or JWE.
type Token struct {
	Type     string `json:"type"`
	KeySlots []int  `json:"key_slots,omitempty"`
	// TPM2 only.
	TPM2PCRs []int `json:"tpm2_pcrs,omitempty"`
	TPM2PIN  *bool `json:"tpm2_pin,omitempty"`
}

// Swap is one swap area from /proc/swaps.
type Swap struct {
	Index         int     `json:"index"`
	Kind          string  `json:"kind"`
	Device        string  `json:"device,omitempty"`
	Path          string  `json:"path,omitempty"` // swap file path
	Encryption    string  `json:"encryption"`
	UnknownReason string  `json:"unknown_reason,omitempty"`
	Layers        []Layer `json:"layers,omitempty"`
}

// Database is one database instance found from a listener (D-361: no login).
type Database struct {
	Tech    string `json:"tech"`
	Port    int    `json:"port,omitempty"`
	Version string `json:"version,omitempty"`
	DataDir string `json:"data_dir,omitempty"`
	// VolumeMount is the mount point of the volume holding DataDir, "" when
	// the join failed.
	VolumeMount      string `json:"volume_mount,omitempty"`
	NativeEncryption string `json:"native_encryption"`
	KeyManager       string `json:"key_manager"`
	// KeyFilePath is the key file a config names (stat only, never opened).
	KeyFilePath  string `json:"key_file_path,omitempty"`
	KeyFileOwner string `json:"key_file_owner,omitempty"`
	KeyFileMode  string `json:"key_file_mode,omitempty"`
	// Unencrypted lists what native encryption leaves out: "redo_log",
	// "undo_log", "binlog", "tables". Drives db.partial_encryption.
	Unencrypted []string `json:"unencrypted,omitempty"`
	// Settings holds allowlisted config keys and their values, e.g.
	// "innodb_redo_log_encrypt": "ON". Only keys on the per-technology
	// allowlist ever reach this map.
	Settings      map[string]string `json:"settings,omitempty"`
	UnknownReason string            `json:"unknown_reason,omitempty"`
}

// K8sEncryption is a self-managed control plane's Secrets encryption config.
// Found is false when the API server runs with no config (Secrets are stored
// in plain text).
type K8sEncryption struct {
	Source     string `json:"source"`
	Found      bool   `json:"found"`
	ConfigPath string `json:"config_path,omitempty"`
	Owner      string `json:"owner,omitempty"`
	Group      string `json:"group,omitempty"`
	Mode       string `json:"mode,omitempty"`
	// ModifiedAt approximates the age of the keys in the file.
	ModifiedAt string            `json:"modified_at,omitempty"`
	Rules      []K8sResourceRule `json:"rules,omitempty"`
}

// K8sResourceRule is one resources entry: the resources and providers in order.
type K8sResourceRule struct {
	Resources []string      `json:"resources"`
	Providers []K8sProvider `json:"providers"`
}

// K8sProvider is one provider. Never a key name's secret value.
type K8sProvider struct {
	Type string `json:"type"`
	// APIVersion is the kms provider's apiVersion (v1, v2).
	APIVersion string `json:"api_version,omitempty"`
	// Name is the kms plugin name.
	Name     string `json:"name,omitempty"`
	KeyCount int    `json:"key_count,omitempty"`
}

var (
	reShort   = regexp.MustCompile(`^[A-Za-z0-9._:+@/-]{0,128}$`)
	reUUID    = regexp.MustCompile(`^[A-Za-z0-9{}-]{0,64}$`)
	reMode    = regexp.MustCompile(`^(|[0-7]{3,4}|[-dlrwxsStT]{10})$`)
	reVersion = regexp.MustCompile(`^[A-Za-z0-9._+-]{0,64}$`)
	// reK8sResource admits the "*.*" and "*.<group>" wildcards an
	// EncryptionConfiguration may list.
	reK8sResource = regexp.MustCompile(`^[A-Za-z0-9._*-]{1,128}$`)
)

func oneOf(v string, allowed ...string) bool {
	for _, a := range allowed {
		if v == a {
			return true
		}
	}
	return false
}

func validTime(s string) bool {
	if s == "" {
		return true
	}
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

// validPath accepts an absolute POSIX path or a Windows drive path, with no
// control characters. Paths are host data, so they are bounded, not enumerated.
func validPath(p string, allowEmpty bool) bool {
	if p == "" {
		return allowEmpty
	}
	if len(p) > maxPathLen {
		return false
	}
	for _, r := range p {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	if strings.HasPrefix(p, "/") {
		return true
	}
	// "C:", "C:\", "C:\Data", or a volume GUID path for an unlettered volume.
	if len(p) >= 2 && p[1] == ':' && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) {
		return true
	}
	return strings.HasPrefix(p, `\\?\Volume{`)
}

func validEncryption(e string) bool { return oneOf(e, EncHostFDE, EncNone, EncUnknown) }

func validLayer(l Layer) error {
	if !oneOf(l.Format, LayerLUKS1, LayerLUKS2, LayerPlain, LayerBitLockerLin, LayerTCrypt, LayerBitLocker, LayerFileVault, LayerAppleHardware, LayerHardware) {
		return fmt.Errorf("unknown layer format %q", l.Format)
	}
	if !reUUID.MatchString(l.UUID) || !reShort.MatchString(l.Device) || !reShort.MatchString(l.Cipher) || !reShort.MatchString(l.Hash) {
		return fmt.Errorf("layer field has an unexpected shape")
	}
	if l.KeyBits < 0 || l.KeyBits > 1024 || l.SectorSize < 0 || l.SectorSize > 65536 || l.Digests < 0 || l.Digests > 64 {
		return fmt.Errorf("layer value out of range")
	}
	if len(l.KeySlots) > MaxKeySlots || len(l.Tokens) > MaxTokens {
		return fmt.Errorf("too many key slots or tokens")
	}
	for _, k := range l.KeySlots {
		if k.Index < 0 || k.Index >= MaxKeySlots || k.KeyBits < 0 || k.KeyBits > 1024 {
			return fmt.Errorf("key slot out of range")
		}
		if !oneOf(k.KDF, KDFPBKDF2, KDFArgon2i, KDFArgon2id, "unknown") || !reShort.MatchString(k.AreaCipher) {
			return fmt.Errorf("key slot has an unknown kdf or cipher shape")
		}
		if k.Iterations < 0 || k.TimeCost < 0 || k.MemoryKiB < 0 || k.CPUs < 0 {
			return fmt.Errorf("key slot cost is negative")
		}
	}
	for _, t := range l.Tokens {
		if !oneOf(t.Type, TokenTPM2, TokenFIDO2, TokenPKCS11, TokenClevis, TokenOther) {
			return fmt.Errorf("unknown token type %q", t.Type)
		}
		if len(t.KeySlots) > MaxKeySlots || len(t.TPM2PCRs) > 24 {
			return fmt.Errorf("token lists too long")
		}
		for _, p := range t.TPM2PCRs {
			if p < 0 || p > 23 {
				return fmt.Errorf("tpm2 pcr out of range")
			}
		}
	}
	if !oneOf(l.ConversionState, "", ConvFullyDecrypted, ConvFullyEncrypted, ConvEncrypting, ConvDecrypting, ConvEncryptionPaused, ConvDecryptionPaused) {
		return fmt.Errorf("unknown conversion state %q", l.ConversionState)
	}
	if l.ConversionPercent != nil && (*l.ConversionPercent < 0 || *l.ConversionPercent > 100) {
		return fmt.Errorf("conversion percent out of range")
	}
	if len(l.Unlock) > 16 {
		return fmt.Errorf("too many unlock methods")
	}
	for _, u := range l.Unlock {
		if !oneOf(u, UnlockPassphrase, UnlockTPM, UnlockTPMPIN, UnlockTPMStartupKey, UnlockTPMPINKey, UnlockFIDO2, UnlockPKCS11, UnlockNetwork, UnlockRecoveryKey, UnlockExternalKey, UnlockCertificate, UnlockADAccount, UnlockUserPassword, UnlockOther) {
			return fmt.Errorf("unknown unlock method %q", u)
		}
	}
	return nil
}

func validLayers(ls []Layer) error {
	if len(ls) > 4 {
		return fmt.Errorf("too many layers")
	}
	for _, l := range ls {
		if err := validLayer(l); err != nil {
			return err
		}
	}
	return nil
}

// Validate is the hub's gate and the agent's self-check: every string is an
// enum, a fixed format, a bounded path or a time.
func (r Report) Validate() error {
	statuses := []string{StatusOK, StatusPartial, StatusDisabled, StatusNotPermitted, StatusUnsupported, StatusFailed}
	if !oneOf(r.Status, statuses...) {
		return fmt.Errorf("unknown status %q", r.Status)
	}
	if r.HeadersStatus != "" && !oneOf(r.HeadersStatus, statuses...) {
		return fmt.Errorf("unknown headers status %q", r.HeadersStatus)
	}
	if len(r.Detail) > 200 {
		return fmt.Errorf("detail is longer than 200 bytes")
	}
	if !validTime(r.CollectedAt) {
		return fmt.Errorf("collected_at is not RFC 3339")
	}
	if len(r.Volumes) > MaxVolumes || len(r.Swaps) > MaxSwaps || len(r.Databases) > MaxDatabases {
		return fmt.Errorf("too many volumes, swaps or databases")
	}
	seen := map[string]bool{}
	for i, v := range r.Volumes {
		if !validPath(v.Mount, false) {
			return fmt.Errorf("volume %d: mount is not an absolute path or drive", i)
		}
		if seen[v.Mount] {
			return fmt.Errorf("volume %d: duplicate mount", i)
		}
		seen[v.Mount] = true
		if !reShort.MatchString(v.FSType) || !reShort.MatchString(v.Device) || v.SizeBytes < 0 {
			return fmt.Errorf("volume %d: field has an unexpected shape", i)
		}
		if !oneOf(v.Role, RoleOS, RoleData, RoleBoot, RoleRemovable, RoleNotLocal) {
			return fmt.Errorf("volume %d: unknown role %q", i, v.Role)
		}
		if !validEncryption(v.Encryption) || len(v.UnknownReason) > 200 {
			return fmt.Errorf("volume %d: unknown encryption %q", i, v.Encryption)
		}
		if err := validLayers(v.Layers); err != nil {
			return fmt.Errorf("volume %d: %w", i, err)
		}
	}
	for i, s := range r.Swaps {
		if s.Index < 0 || s.Index >= MaxSwaps || !oneOf(s.Kind, SwapPartition, SwapFile, SwapZram) {
			return fmt.Errorf("swap %d: unknown kind or index", i)
		}
		if !reShort.MatchString(s.Device) || !validPath(s.Path, true) || !validEncryption(s.Encryption) || len(s.UnknownReason) > 200 {
			return fmt.Errorf("swap %d: field has an unexpected shape", i)
		}
		if err := validLayers(s.Layers); err != nil {
			return fmt.Errorf("swap %d: %w", i, err)
		}
	}
	for i, d := range r.Databases {
		if err := d.validate(); err != nil {
			return fmt.Errorf("database %d: %w", i, err)
		}
	}
	if r.Kubernetes != nil {
		if err := r.Kubernetes.validate(); err != nil {
			return fmt.Errorf("kubernetes: %w", err)
		}
	}
	return nil
}

func (d Database) validate() error {
	if !oneOf(d.Tech, DBPostgres, DBMySQL, DBMariaDB, DBMongoDB, DBMSSQL, DBRedis) {
		return fmt.Errorf("unknown tech %q", d.Tech)
	}
	if d.Port < 0 || d.Port > 65535 || !reVersion.MatchString(d.Version) {
		return fmt.Errorf("port or version has an unexpected shape")
	}
	if !validPath(d.DataDir, true) || !validPath(d.VolumeMount, true) || !validPath(d.KeyFilePath, true) {
		return fmt.Errorf("path has an unexpected shape")
	}
	if !oneOf(d.NativeEncryption, NativeOn, NativeOff, NativePartial, NativeUnknown) {
		return fmt.Errorf("unknown native encryption %q", d.NativeEncryption)
	}
	if !oneOf(d.KeyManager, KeyMgrFileOnHost, KeyMgrKMIP, KeyMgrVault, KeyMgrCloudKMS, KeyMgrNone, KeyMgrUnknown) {
		return fmt.Errorf("unknown key manager %q", d.KeyManager)
	}
	if !reShort.MatchString(d.KeyFileOwner) || !reMode.MatchString(d.KeyFileMode) || len(d.UnknownReason) > 200 {
		return fmt.Errorf("key file field has an unexpected shape")
	}
	for _, u := range d.Unencrypted {
		if !oneOf(u, "redo_log", "undo_log", "binlog", "tables", "temp") {
			return fmt.Errorf("unknown unencrypted part %q", u)
		}
	}
	if len(d.Settings) > 32 {
		return fmt.Errorf("too many settings")
	}
	for k, v := range d.Settings {
		if !reShort.MatchString(k) || len(v) > maxPathLen || strings.ContainsAny(v, "\x00\r\n") {
			return fmt.Errorf("setting has an unexpected shape")
		}
	}
	return nil
}

func (k K8sEncryption) validate() error {
	if !oneOf(k.Source, K8sSourceStaticPod, K8sSourceK3s, K8sSourceRKE2) {
		return fmt.Errorf("unknown source %q", k.Source)
	}
	if !validPath(k.ConfigPath, true) || !reShort.MatchString(k.Owner) || !reShort.MatchString(k.Group) || !reMode.MatchString(k.Mode) || !validTime(k.ModifiedAt) {
		return fmt.Errorf("config file field has an unexpected shape")
	}
	if len(k.Rules) > MaxK8sRules {
		return fmt.Errorf("too many rules")
	}
	for _, r := range k.Rules {
		if len(r.Resources) > 64 || len(r.Providers) > MaxK8sProvs {
			return fmt.Errorf("rule lists too long")
		}
		for _, res := range r.Resources {
			if !reK8sResource.MatchString(res) {
				return fmt.Errorf("resource has an unexpected shape")
			}
		}
		for _, p := range r.Providers {
			if !oneOf(p.Type, K8sIdentity, K8sAESCBC, K8sAESGCM, K8sSecretbox, K8sKMS) {
				return fmt.Errorf("unknown provider %q", p.Type)
			}
			if !oneOf(p.APIVersion, "", "v1", "v2") || !reShort.MatchString(p.Name) || p.KeyCount < 0 || p.KeyCount > 64 {
				return fmt.Errorf("provider field has an unexpected shape")
			}
		}
	}
	return nil
}
