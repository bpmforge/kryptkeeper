// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
)

var rsaTypeRe = regexp.MustCompile(`^rsa-(\d{3,5})$`)

// algorithmFor maps a transit key type to the algorithm name the policy
// profiles understand, its size where the type names one, and its usage.
func algorithmFor(t string) (algorithm string, bits int, usage string) {
	switch t {
	case "aes128-gcm96":
		return "AES-128-GCM", 128, "encrypt,decrypt"
	case "aes256-gcm96":
		return "AES-256-GCM", 256, "encrypt,decrypt"
	case "chacha20-poly1305":
		return "ChaCha20-Poly1305", 256, "encrypt,decrypt"
	case "xchacha20-poly1305":
		return "XChaCha20-Poly1305", 256, "encrypt,decrypt"
	case "ed25519":
		return "Ed25519", 0, "sign,verify"
	case "ecdsa-p256":
		return "ECDSA-P-256", 0, "sign,verify"
	case "ecdsa-p384":
		return "ECDSA-P-384", 0, "sign,verify"
	case "ecdsa-p521":
		return "ECDSA-P-521", 0, "sign,verify"
	case "hmac":
		return "HMAC", 0, "sign,verify"
	}
	if m := rsaTypeRe.FindStringSubmatch(t); m != nil {
		n, _ := strconv.Atoi(m[1])
		return "RSA-" + m[1], n, "encrypt,decrypt,sign,verify"
	}
	return truncate(t, 64), 0, ""
}

// transit lists the transit keys of each mount and reads each key's
// metadata. The keys map holds creation times only (see versionTime); no public key
// or key bytes are decoded.
func (r *run) transit(ctx context.Context, mounts []string) error {
	var failed int
	var first error
	note := func(err error) {
		failed++
		if first == nil {
			first = err
		}
	}
	skipped := 0
	for _, m := range mounts {
		var lk dataEnvelope[listKeys]
		if err := r.a.do(ctx, methodList, m+"/keys", nil, &lk); err != nil {
			if status(err) != 404 {
				note(err)
			}
			continue
		}
		for _, name := range lk.Data.Keys {
			if ctx.Err() != nil {
				break
			}
			if !transitNameRe.MatchString(name) {
				skipped++
				continue
			}
			var k dataEnvelope[transitKey]
			if err := r.a.do(ctx, methodGet, m+"/keys/"+name, nil, &k); err != nil {
				note(err)
				continue
			}
			r.transitKey(m, name, k.Data)
		}
	}
	if skipped > 0 {
		r.failClass("transit", inv.ClassNotSupported, fmt.Sprintf("%d transit key names are outside the readable name set and were not read", skipped))
	}
	if first != nil {
		return fmt.Errorf("%w (%d reads failed)", first, failed)
	}
	return nil
}

func (r *run) transitKey(mount, name string, k transitKey) {
	algorithm, bits, usage := algorithmFor(k.Type)
	judged := cryptopolicy.Default().Evaluate(algorithm, cryptopolicy.Parameters{Bits: bits}, r.c.now())
	native := mount + "/" + name
	attrs := inv.Attributes{
		"mount": mount, "key_type": truncate(k.Type, 64), "latest_version": k.LatestVersion,
		"min_encryption_version": k.MinEncryptionVersion, "min_decryption_version": k.MinDecryptionVersion,
		"exportable": k.Exportable, "allow_plaintext_backup": k.AllowPlaintextBackup, "deletion_allowed": k.DeletionAllowed,
	}
	latest := k.LatestVersion
	if latest == 0 {
		for v := range k.Keys {
			if n, err := strconv.Atoi(v); err == nil && n > latest {
				latest = n
			}
		}
	}
	if vt, ok := k.Keys[strconv.Itoa(latest)]; ok && !vt.T.IsZero() {
		attrs["last_rotated_at"] = vt.T.Format(time.RFC3339)
	}
	if vt, ok := k.Keys["1"]; ok && !vt.T.IsZero() {
		attrs["created_at"] = vt.T.Format(time.RFC3339)
	}
	enabled := k.AutoRotatePeriod.D > 0
	asset := inv.Asset{
		Kind: inv.KindKey, NativeID: native, Name: name, Subtype: SubtypeTransit, Algorithm: algorithm,
		StrengthBits: judged.StrengthBits, Usage: usage, State: "enabled", Custody: inv.CustodyCustomerManaged,
		RotationEnabled: &enabled, PQCReadiness: judged.Quantum, Attributes: attrs,
	}
	if enabled {
		days := max(1, int(k.AutoRotatePeriod.D/(24*time.Hour)))
		asset.RotationDays = &days
		attrs["rotation_period_days"] = days
	}
	r.add(asset)
	r.result.Links = append(r.result.Links, inv.Link{
		From: inv.Endpoint{Kind: inv.KindKey, NativeID: native}, Relation: inv.RelStoredIn,
		To: inv.Endpoint{Kind: inv.KindResource, NativeID: r.server},
	})
}
