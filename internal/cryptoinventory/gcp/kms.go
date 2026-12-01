// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"net/url"
	"strconv"
	"strings"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
)

// Subtypes of the assets the collector reports.
const (
	SubtypeKey         = "gcp-kms-key"
	SubtypeBucket      = "gcp-storage-bucket"
	SubtypeDisk        = "gcp-compute-disk"
	SubtypeDataset     = "gcp-bigquery-dataset"
	SubtypeSQLInstance = "gcp-sql-instance"
)

type cryptoKey struct {
	Name             string `json:"name"`
	Purpose          string `json:"purpose"`
	CreateTime       string `json:"createTime"`
	NextRotationTime string `json:"nextRotationTime"`
	RotationPeriod   string `json:"rotationPeriod"`
	ImportOnly       bool   `json:"importOnly"`
	CryptoKeyBackend string `json:"cryptoKeyBackend"`
	VersionTemplate  struct {
		ProtectionLevel string `json:"protectionLevel"`
		Algorithm       string `json:"algorithm"`
	} `json:"versionTemplate"`
	// Primary is read for its state and, as a fallback, its algorithm. The
	// version itself is never requested.
	Primary *struct {
		State           string `json:"state"`
		ProtectionLevel string `json:"protectionLevel"`
		Algorithm       string `json:"algorithm"`
	} `json:"primary"`
}

const unspecifiedAlgorithm = "CRYPTO_KEY_VERSION_ALGORITHM_UNSPECIFIED"

// keys reads the key rings of the scope, or every ring of the project when
// the scope names none.
func (r *run) keys(ctx context.Context, s *session, rings []string, now time.Time) error {
	if len(rings) == 0 {
		var err error
		if rings, err = r.discoverRings(ctx, s); err != nil {
			return err
		}
	}
	for _, ring := range rings {
		if !keyRingRe.MatchString(ring) {
			continue
		}
		err := list(ctx, s, s.opts.KMSBase, "/v1/"+ring+"/cryptoKeys", nil,
			func(p *struct {
				CryptoKeys    []cryptoKey `json:"cryptoKeys"`
				NextPageToken string      `json:"nextPageToken"`
			}) string {
				return p.NextPageToken
			},
			func(p *struct {
				CryptoKeys    []cryptoKey `json:"cryptoKeys"`
				NextPageToken string      `json:"nextPageToken"`
			}) {
				for _, k := range p.CryptoKeys {
					if k.Name != "" {
						r.addKey(ring, k, now)
					}
				}
			})
		if err != nil {
			// One ring's refusal leaves the others readable: report it by itself.
			r.fail("kms", strings.Split(ring, "/")[3], err)
		}
	}
	return nil
}

func (r *run) discoverRings(ctx context.Context, s *session) ([]string, error) {
	type locations struct {
		Locations []struct {
			LocationID string `json:"locationId"`
		} `json:"locations"`
		NextPageToken string `json:"nextPageToken"`
	}
	var ids []string
	if err := list(ctx, s, s.opts.KMSBase, "/v1/projects/"+r.project+"/locations", nil,
		func(p *locations) string { return p.NextPageToken },
		func(p *locations) {
			for _, l := range p.Locations {
				if locationRe.MatchString(l.LocationID) {
					ids = append(ids, l.LocationID)
				}
			}
		}); err != nil {
		return nil, err
	}
	type keyRings struct {
		KeyRings []struct {
			Name string `json:"name"`
		} `json:"keyRings"`
		NextPageToken string `json:"nextPageToken"`
	}
	var rings []string
	for _, loc := range ids {
		err := list(ctx, s, s.opts.KMSBase, "/v1/projects/"+r.project+"/locations/"+loc+"/keyRings", nil,
			func(p *keyRings) string { return p.NextPageToken },
			func(p *keyRings) {
				for _, kr := range p.KeyRings {
					if keyRingRe.MatchString(kr.Name) {
						rings = append(rings, kr.Name)
					}
				}
			})
		if err != nil {
			r.fail("kms", loc, err)
		}
	}
	return rings, nil
}

func custodyOfKey(k cryptoKey) string {
	level := k.VersionTemplate.ProtectionLevel
	if level == "" && k.Primary != nil {
		level = k.Primary.ProtectionLevel
	}
	switch {
	case level == "EXTERNAL" || level == "EXTERNAL_VPC" || k.CryptoKeyBackend != "":
		return inv.CustodyExternal
	case k.ImportOnly:
		return inv.CustodyImported
	case level == "HSM":
		return inv.CustodyHSM
	default:
		return inv.CustodyCustomerManaged
	}
}

// rotationDays reads a protobuf duration such as "7776000s".
func rotationDays(period string) (int, bool) {
	sec, err := strconv.ParseFloat(strings.TrimSuffix(period, "s"), 64)
	if err != nil || sec <= 0 {
		return 0, false
	}
	return int(sec / 86400), true
}

func (r *run) addKey(ring string, k cryptoKey, now time.Time) {
	algorithm := k.VersionTemplate.Algorithm
	if (algorithm == "" || algorithm == unspecifiedAlgorithm) && k.Primary != nil {
		algorithm = k.Primary.Algorithm
	}
	if algorithm == unspecifiedAlgorithm {
		algorithm = ""
	}
	judged := cryptopolicy.Default().Evaluate(algorithm, cryptopolicy.Parameters{}, now)
	parts := strings.Split(ring, "/")
	state := "Enabled"
	if k.Primary != nil && k.Primary.State != "" {
		state = k.Primary.State
	}
	a := inv.Asset{
		Kind: inv.KindKey, NativeID: k.Name, Name: k.Name[strings.LastIndex(k.Name, "/")+1:], Subtype: SubtypeKey,
		Account: parts[1], Region: parts[3], Algorithm: algorithm, StrengthBits: judged.StrengthBits,
		Usage: k.Purpose, State: state, Custody: custodyOfKey(k), PQCReadiness: judged.Quantum,
		Attributes: inv.Attributes{"key_id": k.Name, "location": ring},
	}
	if algorithm == "" {
		a.PQCReadiness = cryptopolicy.Unknown
	}
	level := k.VersionTemplate.ProtectionLevel
	if level != "" {
		a.Attributes["protection_level"] = level
	}
	if k.ImportOnly {
		a.Attributes["import_only"] = true
	}
	// Google rotates symmetric keys only; an asymmetric or MAC key has no
	// rotation setting to report, so the answer stays "not applicable".
	if k.Purpose == "ENCRYPT_DECRYPT" {
		on := k.RotationPeriod != ""
		a.RotationEnabled = &on
		if days, ok := rotationDays(k.RotationPeriod); ok {
			a.RotationDays = &days
			a.Attributes["rotation_period_days"] = days
		}
	}
	if k.CreateTime != "" {
		a.Attributes["created_at"] = k.CreateTime
	}
	if k.NextRotationTime != "" {
		a.Attributes["next_rotation_at"] = k.NextRotationTime
	}
	r.custody[k.Name] = a.Custody
	r.add(a)
}

// keyOnly drops the version a resource names: relations point at the key.
func keyOnly(name string) string {
	if i := strings.Index(name, "/cryptoKeyVersions/"); i >= 0 {
		return name[:i]
	}
	return name
}

// protected records a resource and, when a Cloud KMS key protects it, the
// relation. Without a key Google encrypts with a key it manages.
func (r *run) protected(a inv.Asset, keyName string) {
	key := keyOnly(keyName)
	if key == "" {
		a.Encryption, a.Custody = inv.EncryptionProviderDefault, inv.CustodyProviderManaged
		r.add(a)
		return
	}
	a.Encryption = inv.EncryptionKMS
	a.Custody = r.custody[key]
	if a.Custody == "" {
		// A key we did not list is still one the customer chose.
		a.Custody = inv.CustodyCustomerManaged
	}
	a.Attributes["kms_key"] = key
	r.result.Links = append(r.result.Links, inv.Link{
		From: inv.KeyEnd(key), Relation: inv.RelProtects, To: inv.Endpoint{Kind: a.Kind, NativeID: a.NativeID},
	})
	r.add(a)
}

func resource(subtype, nativeID, name, region string) inv.Asset {
	return inv.Asset{Kind: inv.KindResource, Subtype: subtype, NativeID: nativeID, Name: name, Region: region, Attributes: inv.Attributes{}}
}

func esc(s string) string { return url.PathEscape(s) }
