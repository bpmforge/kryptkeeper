// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package host

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/hostcrypto"
)

// Subtypes of the W44 host storage assets (D-364). They double as the
// retirement scope of the storage block (StorageSubtypes).
const (
	SubtypeVolume          = "host-volume"
	SubtypeSwap            = "host-swap"
	SubtypeLUKSKey         = "luks-volume-key"
	SubtypeBitLockerKey    = "bitlocker-fvek"
	SubtypeFileVaultKey    = "filevault-volume-key"
	SubtypeK8sCluster      = "k8s-cluster"
	subtypeDBPrefix        = "db-"
	custodyHost            = "host"
	encryptionNative       = "native"
	attrBudget             = 3600 // maxAttributesJSON is 4096; leave room for the keys the store adds
	maxClamped             = 500
	maxSettingsAttr        = 40
	maxSettingValueLen     = 200
	secretsResource        = "secrets"
	k8sNativeID            = "k8s/control-plane"
	unknownCipher          = "unknown"
	stateActive            = "active"
	attrDroppedOverBudget  = "attributes_trimmed"
	cipherHardware         = "hardware"
	cipherXTSPrefixBitlock = "xts-aes"
)

// StorageSubtypes is every subtype the storage block owns. The agent's host
// source also holds Bluetooth assets; a storage run retires only these.
var StorageSubtypes = []string{
	SubtypeVolume, SubtypeSwap, SubtypeLUKSKey, SubtypeBitLockerKey, SubtypeFileVaultKey, SubtypeK8sCluster,
	subtypeDBPrefix + hostcrypto.DBPostgres, subtypeDBPrefix + hostcrypto.DBMySQL, subtypeDBPrefix + hostcrypto.DBMariaDB,
	subtypeDBPrefix + hostcrypto.DBMongoDB, subtypeDBPrefix + hostcrypto.DBMSSQL, subtypeDBPrefix + hostcrypto.DBRedis,
}

// BluetoothSubtypes is the Bluetooth block's retirement scope.
var BluetoothSubtypes = []string{cryptoinventory.SubtypeBTAdapter, cryptoinventory.SubtypeBTBond}

// StorageIngestible reports whether a storage status is stored: only a
// complete or partial collection says something about the host.
func StorageIngestible(status string) bool {
	return status == hostcrypto.StatusOK || status == hostcrypto.StatusPartial
}

func volumeNativeID(mount string) string { return "volume/" + mount }
func swapNativeID(i int) string          { return fmt.Sprintf("swap/%d", i) }

// clamp keeps every string within the store's attribute cap: a path may be
// 1 KiB on the wire, and one oversized value would otherwise fail the whole
// refresh. A value that looks like key material is dropped, not truncated.
func clamp(a cryptoinventory.Attributes) {
	for k, v := range a {
		switch x := v.(type) {
		case string:
			if strings.Contains(x, "-----BEGIN") {
				delete(a, k)
				continue
			}
			a[k] = clampStr(x, maxClamped)
		case []string:
			out := make([]any, 0, len(x))
			for _, e := range x {
				if !strings.Contains(e, "-----BEGIN") {
					out = append(out, clampStr(e, maxClamped))
				}
			}
			if len(out) > 50 {
				out = out[:50]
			}
			a[k] = out
		case []any:
			out := make([]any, 0, len(x))
			for _, e := range x {
				if s, ok := e.(string); ok && !strings.Contains(s, "-----BEGIN") {
					out = append(out, clampStr(s, maxClamped))
				}
			}
			if len(out) > 50 {
				out = out[:50]
			}
			a[k] = out
		}
	}
}

func clampStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	s = s[:n]
	for len(s) > 0 && s[len(s)-1]&0xC0 == 0x80 { // do not cut a rune in half
		s = s[:len(s)-1]
	}
	return s
}

// fit clamps, then drops the listed optional keys in order until the encoded
// attributes fit the store's size cap, so a crowded asset loses detail
// instead of failing the run.
func fit(a cryptoinventory.Attributes, optional ...string) cryptoinventory.Attributes {
	clamp(a)
	size := func() int { b, _ := json.Marshal(a); return len(b) }
	for _, k := range optional {
		if size() <= attrBudget {
			return a
		}
		if _, ok := a[k]; ok {
			delete(a, k)
			a[attrDroppedOverBudget] = true
		}
	}
	return a
}

// keySubtype maps an encryption layer to its key asset. dm-crypt formats
// without a readable header (plain, tcrypt) still have a volume key.
func keySubtype(format string) string {
	switch format {
	case hostcrypto.LayerBitLocker, hostcrypto.LayerBitLockerLin, hostcrypto.LayerHardware:
		return SubtypeBitLockerKey
	case hostcrypto.LayerFileVault, hostcrypto.LayerAppleHardware:
		return SubtypeFileVaultKey
	}
	return SubtypeLUKSKey
}

// effectiveBits turns the header's key size into AES strength: LUKS XTS
// stores two keys, so aes-xts 512 bits is AES-256, while BitLocker already
// names the AES size (xts-aes-128).
func effectiveBits(cipher string, keyBits int) int {
	c := strings.ToLower(cipher)
	switch {
	case keyBits <= 0 || c == "" || c == unknownCipher || c == cipherHardware:
		return 0
	case strings.HasPrefix(c, cipherXTSPrefixBitlock):
		return keyBits
	case strings.Contains(c, "xts"):
		return keyBits / 2
	}
	return keyBits
}

func kdfSummary(l hostcrypto.Layer) (list []string, argonMinKiB, pbkdf2Slots int) {
	argonMinKiB = -1
	for _, k := range l.KeySlots {
		switch k.KDF {
		case hostcrypto.KDFArgon2i, hostcrypto.KDFArgon2id:
			list = append(list, fmt.Sprintf("slot%d:%s:m=%dKiB:t=%d:p=%d", k.Index, k.KDF, k.MemoryKiB, k.TimeCost, k.CPUs))
			if argonMinKiB < 0 || k.MemoryKiB < argonMinKiB {
				argonMinKiB = k.MemoryKiB
			}
		case hostcrypto.KDFPBKDF2:
			list = append(list, fmt.Sprintf("slot%d:pbkdf2:i=%d", k.Index, k.Iterations))
			pbkdf2Slots++
		default:
			list = append(list, fmt.Sprintf("slot%d:%s", k.Index, k.KDF))
		}
	}
	return list, argonMinKiB, pbkdf2Slots
}

func tokenSummary(l hostcrypto.Layer) (list []string, types []string, tpm2PIN bool) {
	for _, t := range l.Tokens {
		s := t.Type
		if t.Type == hostcrypto.TokenTPM2 {
			pcrs := make([]string, len(t.TPM2PCRs))
			for i, p := range t.TPM2PCRs {
				pcrs[i] = strconv.Itoa(p)
			}
			pin := t.TPM2PIN != nil && *t.TPM2PIN
			tpm2PIN = tpm2PIN || pin
			s += ":pcrs=" + strings.Join(pcrs, ",") + ":pin=" + strconv.FormatBool(pin)
		}
		list = append(list, s)
		if !slices.Contains(types, t.Type) {
			types = append(types, t.Type)
		}
	}
	return list, types, tpm2PIN
}

// layerKey builds the volume key asset of one layer. owner is the native id
// of the volume or swap it sits under, used when the layer has no id of its own.
func layerKey(l hostcrypto.Layer, owner string, profile cryptopolicy.Profile, now time.Time) (cryptoinventory.Asset, error) {
	id := l.UUID
	if id == "" {
		id = l.Device
	}
	if id == "" {
		id = owner
	}
	attrs, err := attributes(l, "uuid", "key_slots", "tokens", "unlock")
	if err != nil {
		return cryptoinventory.Asset{}, err
	}
	kdf, argonMin, pbkdf2 := kdfSummary(l)
	tokens, types, tpm2PIN := tokenSummary(l)
	attrs["key_slot_count"] = len(l.KeySlots)
	if len(kdf) > 0 {
		attrs["kdf"] = kdf
		attrs["kdf_pbkdf2_slots"] = pbkdf2
		if argonMin >= 0 {
			attrs["kdf_argon2_min_memory_kib"] = argonMin
		}
	}
	if len(tokens) > 0 {
		attrs["tokens"] = tokens
		attrs["token_types"] = types
		attrs["tpm2_pin"] = tpm2PIN
	}
	if len(l.Unlock) > 0 {
		attrs["unlock"] = l.Unlock
	}
	cipher := l.Cipher
	if cipher == "" {
		cipher = unknownCipher
	}
	attrs["cipher"] = cipher
	bits := effectiveBits(cipher, l.KeyBits)
	readiness := cryptopolicy.Unknown
	if bits > 0 && strings.Contains(strings.ToLower(cipher), "aes") {
		if j := profile.Evaluate("AES", cryptopolicy.Parameters{Bits: bits}, now); j.Quantum != "" {
			readiness = j.Quantum
		}
	}
	name := l.Format
	if l.UUID != "" {
		name += " " + clampStr(l.UUID, 8)
	}
	return cryptoinventory.Asset{
		Kind: cryptoinventory.KindKey, Subtype: keySubtype(l.Format), NativeID: "volume-key/" + id, Name: name,
		Algorithm: cipher, StrengthBits: bits, Usage: "ENCRYPT_DECRYPT", State: stateActive, Custody: custodyHost,
		PQCReadiness: readiness, Attributes: fit(attrs, "kdf", "tokens", "unlock", "token_types"),
	}, nil
}

// addLayers appends the key assets of layers and their protects links to the
// volume or swap named by target; the same layer seen twice is one key.
func addLayers(res *cryptoinventory.Result, seen map[string]bool, layers []hostcrypto.Layer, target string, profile cryptopolicy.Profile, now time.Time) error {
	for _, l := range layers {
		key, err := layerKey(l, target, profile, now)
		if err != nil {
			return err
		}
		if !seen[key.NativeID] {
			seen[key.NativeID] = true
			res.Assets = append(res.Assets, key)
		}
		res.Links = append(res.Links, cryptoinventory.Link{
			From:     cryptoinventory.KeyEnd(key.NativeID),
			Relation: cryptoinventory.RelProtects,
			To:       cryptoinventory.Endpoint{Kind: cryptoinventory.KindResource, NativeID: target},
		})
	}
	return nil
}

func firstLayer(ls []hostcrypto.Layer) (hostcrypto.Layer, bool) {
	if len(ls) == 0 {
		return hostcrypto.Layer{}, false
	}
	return ls[0], true
}

// layerFacts copies the layer facts a finding on the volume itself needs, so
// the volume page does not need its key.
func layerFacts(attrs cryptoinventory.Attributes, ls []hostcrypto.Layer) {
	l, ok := firstLayer(ls)
	if !ok {
		return
	}
	attrs["layer_format"] = l.Format
	attrs["cipher"] = l.Cipher
	attrs["key_bits"] = l.KeyBits
	if l.ProtectionOn != nil {
		attrs["protection_on"] = *l.ProtectionOn
	}
	if l.ConversionState != "" {
		attrs["conversion_state"] = l.ConversionState
	}
	if len(l.Unlock) > 0 {
		attrs["unlock"] = l.Unlock
	}
	if l.Locked != nil {
		attrs["locked"] = *l.Locked
	}
}

func databaseAsset(d hostcrypto.Database, volumes map[string]hostcrypto.Volume) (cryptoinventory.Asset, *cryptoinventory.Link, error) {
	attrs, err := attributes(d, "settings", "unencrypted")
	if err != nil {
		return cryptoinventory.Asset{}, nil, err
	}
	if len(d.Unencrypted) > 0 {
		attrs["unencrypted"] = d.Unencrypted
	}
	var settings []string
	for k, v := range d.Settings {
		settings = append(settings, clampStr(k+"="+clampStr(v, maxSettingValueLen), maxClamped))
	}
	slices.Sort(settings)
	if len(settings) > maxSettingsAttr {
		settings = settings[:maxSettingsAttr]
	}
	if len(settings) > 0 {
		attrs["settings"] = settings
	}
	vol, joined := volumes[d.VolumeMount]
	if d.VolumeMount != "" && joined {
		attrs["volume_encryption"] = vol.Encryption
	}
	enc := cryptoinventory.EncryptionUnknown
	switch {
	case d.NativeEncryption == hostcrypto.NativeOn || d.NativeEncryption == hostcrypto.NativePartial:
		enc = encryptionNative
	case joined:
		enc = vol.Encryption
	}
	port := strconv.Itoa(d.Port)
	if d.Port == 0 {
		port = "dir" + d.DataDir
	}
	id := fmt.Sprintf("db/%s/%s", d.Tech, port)
	a := cryptoinventory.Asset{
		Kind: cryptoinventory.KindResource, Subtype: subtypeDBPrefix + d.Tech, NativeID: clampStr(id, 1000), Name: d.Tech + ":" + port,
		Encryption: enc, PQCReadiness: cryptopolicy.Unknown, Attributes: fit(attrs, "settings", "unencrypted"),
	}
	var link *cryptoinventory.Link
	if d.VolumeMount != "" && joined {
		link = &cryptoinventory.Link{
			From: cryptoinventory.Endpoint{Kind: cryptoinventory.KindResource, NativeID: a.NativeID}, Relation: cryptoinventory.RelStoredIn,
			To: cryptoinventory.Endpoint{Kind: cryptoinventory.KindResource, NativeID: volumeNativeID(d.VolumeMount)},
		}
	}
	return a, link, nil
}

func k8sAsset(k hostcrypto.K8sEncryption) (cryptoinventory.Asset, error) {
	attrs, err := attributes(k, "rules")
	if err != nil {
		return cryptoinventory.Asset{}, err
	}
	var rules, provTypes []string
	firstProv, firstVersion, covered := "", "", false
	for _, r := range k.Rules {
		var provs []string
		for _, p := range r.Providers {
			s := p.Type
			if p.APIVersion != "" {
				s += "/" + p.APIVersion
			}
			if p.KeyCount > 0 {
				s += "#" + strconv.Itoa(p.KeyCount)
			}
			provs = append(provs, s)
			if !slices.Contains(provTypes, p.Type) {
				provTypes = append(provTypes, p.Type)
			}
		}
		rules = append(rules, "resources="+strings.Join(r.Resources, ",")+";providers="+strings.Join(provs, ","))
		if !covered && slices.ContainsFunc(r.Resources, coversSecrets) && len(r.Providers) > 0 {
			covered, firstProv, firstVersion = true, r.Providers[0].Type, r.Providers[0].APIVersion
		}
	}
	if len(rules) > 0 {
		attrs["rules"] = rules
		attrs["provider_types"] = provTypes
	}
	attrs["secrets_covered"] = covered
	if covered {
		attrs["secrets_first_provider"] = firstProv
		if firstVersion != "" {
			attrs["secrets_first_api_version"] = firstVersion
		}
	}
	enc := cryptoinventory.EncryptionUnknown
	switch {
	case !k.Found, covered && firstProv == hostcrypto.K8sIdentity:
		enc = cryptoinventory.EncryptionNone
	case covered && firstProv == hostcrypto.K8sKMS:
		enc = cryptoinventory.EncryptionKMS
	case covered:
		enc = encryptionNative
	}
	return cryptoinventory.Asset{
		Kind: cryptoinventory.KindResource, Subtype: SubtypeK8sCluster, NativeID: k8sNativeID, Name: "control plane (" + k.Source + ")",
		Encryption: enc, PQCReadiness: cryptopolicy.Unknown, Attributes: fit(attrs, "rules"),
	}, nil
}

// StorageToResult maps a validated storage report to assets and links. A
// status other than ok yields a Result with a ServiceError so the store
// upserts and retires nothing (D-323). A HeadersStatus that is not ok only
// leaves cipher facts unknown; it does not make the report partial.
func StorageToResult(r hostcrypto.Report, profile cryptopolicy.Profile, now time.Time) (cryptoinventory.Result, error) {
	var res cryptoinventory.Result
	volumes := map[string]hostcrypto.Volume{}
	keys := map[string]bool{}
	for _, v := range r.Volumes {
		volumes[v.Mount] = v
		attrs, err := attributes(v, "layers", "mount")
		if err != nil {
			return res, err
		}
		attrs["mount"] = v.Mount
		if v.Role == hostcrypto.RoleNotLocal {
			attrs["not_local"] = true
		}
		layerFacts(attrs, v.Layers)
		id := volumeNativeID(v.Mount)
		res.Assets = append(res.Assets, cryptoinventory.Asset{
			Kind: cryptoinventory.KindResource, Subtype: SubtypeVolume, NativeID: clampStr(id, 1000), Name: clampStr(v.Mount, 200),
			Encryption: v.Encryption, PQCReadiness: cryptopolicy.Unknown, Attributes: fit(attrs, "unlock"),
		})
		if err := addLayers(&res, keys, v.Layers, clampStr(id, 1000), profile, now); err != nil {
			return res, err
		}
	}
	for _, s := range r.Swaps {
		attrs, err := attributes(s, "layers")
		if err != nil {
			return res, err
		}
		layerFacts(attrs, s.Layers)
		id := swapNativeID(s.Index)
		name := s.Path
		if name == "" {
			name = s.Device
		}
		res.Assets = append(res.Assets, cryptoinventory.Asset{
			Kind: cryptoinventory.KindResource, Subtype: SubtypeSwap, NativeID: id, Name: clampStr(name, 200),
			Encryption: s.Encryption, PQCReadiness: cryptopolicy.Unknown, Attributes: fit(attrs, "unlock"),
		})
		if err := addLayers(&res, keys, s.Layers, id, profile, now); err != nil {
			return res, err
		}
	}
	dbIDs := map[string]bool{}
	for _, d := range r.Databases {
		a, link, err := databaseAsset(d, volumes)
		if err != nil {
			return res, err
		}
		if dbIDs[a.NativeID] {
			continue
		}
		dbIDs[a.NativeID] = true
		res.Assets = append(res.Assets, a)
		if link != nil {
			res.Links = append(res.Links, *link)
		}
	}
	if r.Kubernetes != nil {
		a, err := k8sAsset(*r.Kubernetes)
		if err != nil {
			return res, err
		}
		res.Assets = append(res.Assets, a)
	}
	if r.Status != hostcrypto.StatusOK {
		res.ServiceErrors = []cryptoinventory.ServiceError{{Service: "storage", Class: r.Status}}
	}
	return res, nil
}

// coversSecrets reports whether an EncryptionConfiguration resource entry
// matches core Secrets: the API server uses the first rule that matches, and
// "*." (every core resource) and "*.*" (every resource) match Secrets too.
func coversSecrets(res string) bool {
	return res == secretsResource || res == "*." || res == "*.*"
}
