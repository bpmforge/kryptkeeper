// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package cryptoinventory stores what a cloud account holds: keys, secrets,
// the resources those keys protect and the relations between them (W41,
// D-337). Everything is metadata read by list, describe and get-configuration
// calls; no key bytes, secret values or policy documents are ever held.
package cryptoinventory

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	KindKey      = "key"
	KindSecret   = "secret"
	KindResource = "protected_resource"
	// KindCodeUsage is a cryptographic use, dependency or key found in source
	// code by a scan (W42-11, D-346); its native id is the finding fingerprint.
	KindCodeUsage = "code_usage"
	// KindRadioLink is a Bluetooth adapter or bond read from an agent's own
	// host (W43-04, D-352); its native id is hciN or the bond's device reference.
	KindRadioLink = "radio_link"
)

// key_match values of a committed private key (W42-11). A key is only ever
// "not matched": certificates whose SPKI hash is not filled yet are not
// compared, so absence of a match is never reported as proof of none.
const (
	KeyMatched    = "matched"
	KeyNotMatched = "not_matched"
)

const (
	RelProtects = "protects"
	RelWraps    = "wraps"
	RelStoredIn = "stored_in"
	RelUsedBy   = "used_by"
	// RelationSameKeyAs links a private key committed to a repository to a
	// certificate that carries the same public key.
	RelationSameKeyAs = "same_key_as"
	// RelPairedWith links a Bluetooth bond to the adapter it is bonded on.
	RelPairedWith = "paired_with"
)

// Relation end types.
const (
	TypeAsset       = "crypto_asset"
	TypeCertificate = "certificate"
)

// Custody says who holds and manages a key. Resources and secrets carry the
// custody of the key that protects them.
const (
	CustodyProviderOwned   = "provider_owned"
	CustodyProviderManaged = "provider_managed"
	CustodyCustomerManaged = "customer_managed"
	CustodyImported        = "imported"
	CustodyHSM             = "hsm"
	CustodyExternal        = "external"
)

const (
	EncryptionNone            = "none"
	EncryptionProviderDefault = "provider_default"
	EncryptionKMS             = "kms"
	EncryptionDSSE            = "dsse"
	EncryptionUnknown         = "unknown"
)

// StateNotVisible marks a key a resource names but the source cannot
// describe, so "protected by a key we cannot see" is a fact and not a gap.
const StateNotVisible = "not_visible"

// Attributes holds derived provider facts that have no column: booleans,
// numbers, short strings and short string lists.
type Attributes map[string]any

type Asset struct {
	ID           string `json:"id"`
	Tenant       string `json:"tenant"`
	Kind         string `json:"kind"`
	SourceID     string `json:"source_id"`
	NativeID     string `json:"native_id"`
	Name         string `json:"name"`
	Subtype      string `json:"subtype"`
	Account      string `json:"account"`
	Region       string `json:"region"`
	Algorithm    string `json:"algorithm"`
	StrengthBits int    `json:"strength_bits"`
	Usage        string `json:"usage"`
	State        string `json:"state"`
	Custody      string `json:"custody"`
	Encryption   string `json:"encryption"`
	// RotationEnabled is nil where rotation does not apply or is unknown.
	RotationEnabled *bool      `json:"rotation_enabled"`
	RotationDays    *int       `json:"rotation_days"`
	PQCReadiness    string     `json:"pqc_readiness"`
	Attributes      Attributes `json:"attributes"`
	FirstSeenAt     string     `json:"first_seen_at"`
	LastSeenAt      string     `json:"last_seen_at"`
	CurrentlyActive bool       `json:"currently_active"`
	RemovedAt       string     `json:"removed_at,omitempty"`
}

// Endpoint is one end of a collected relation: an asset of the same source,
// named by kind and native id, or a certificate named by its inventory id.
type Endpoint struct {
	Kind          string
	NativeID      string
	CertificateID string
}

// KeyEnd names a key of this source.
func KeyEnd(nativeID string) Endpoint { return Endpoint{Kind: KindKey, NativeID: nativeID} }

// Link is a relation as a collector reports it.
type Link struct {
	From     Endpoint
	Relation string
	To       Endpoint
}

// Relation is a stored relation.
type Relation struct {
	Tenant      string `json:"tenant"`
	FromType    string `json:"from_type"`
	FromID      string `json:"from_id"`
	Relation    string `json:"relation"`
	ToType      string `json:"to_type"`
	ToID        string `json:"to_id"`
	SourceID    string `json:"source_id"`
	FirstSeenAt string `json:"first_seen_at"`
	LastSeenAt  string `json:"last_seen_at"`
}

// ServiceError reports one service a collector could not read. Class is a
// fixed word safe to show a user; Detail belongs in the server log only.
type ServiceError struct {
	Service string
	Region  string
	Class   string
	Detail  string
}

// Result is what one collector run saw.
type Result struct {
	Assets        []Asset
	Links         []Link
	ServiceErrors []ServiceError
	// Facts are account-level settings; nil leaves the stored ones alone.
	Facts Attributes
}

// Partial reports that some service was not read, so absence proves nothing
// and the refresh must retire nothing.
func (r Result) Partial() bool { return len(r.ServiceErrors) > 0 }

const (
	maxColumnLen      = 2048
	maxAttrStringLen  = 512
	maxAttrListLen    = 50
	maxAttrCount      = 40
	maxAttributesJSON = 4096
)

// refusedContent are the marks of material that must never be stored: a PEM
// block (key or certificate body) or an IAM-style policy document.
var refusedContent = []string{"-----BEGIN", `"Statement"`, `"Principal"`}

func checkText(field, v string, max int) error {
	if len(v) > max {
		return fmt.Errorf("%s is longer than %d bytes", field, max)
	}
	if !utf8.ValidString(v) || strings.ContainsRune(v, 0) {
		return fmt.Errorf("%s is not text", field)
	}
	for _, mark := range refusedContent {
		if strings.Contains(v, mark) {
			return fmt.Errorf("%s looks like key material or a policy document", field)
		}
	}
	return nil
}

func validKind(k string) bool {
	return k == KindKey || k == KindSecret || k == KindResource || k == KindCodeUsage || k == KindRadioLink
}

func validRelation(r string) bool {
	return r == RelProtects || r == RelWraps || r == RelStoredIn || r == RelUsedBy || r == RelationSameKeyAs || r == RelPairedWith
}

// validate is the store's gate: a collector bug must fail the refresh rather
// than write material the inventory promises never to hold.
func (a Asset) validate() error {
	if !validKind(a.Kind) {
		return fmt.Errorf("unknown asset kind %q", a.Kind)
	}
	if strings.TrimSpace(a.NativeID) == "" {
		return fmt.Errorf("asset has no native id")
	}
	for _, f := range [...]struct{ name, v string }{
		{"native_id", a.NativeID}, {"name", a.Name}, {"subtype", a.Subtype}, {"account", a.Account},
		{"region", a.Region}, {"algorithm", a.Algorithm}, {"usage", a.Usage}, {"state", a.State},
		{"custody", a.Custody}, {"encryption", a.Encryption}, {"pqc_readiness", a.PQCReadiness},
	} {
		if err := checkText(f.name, f.v, maxColumnLen); err != nil {
			return err
		}
	}
	_, err := a.Attributes.encode()
	return err
}

func (a Attributes) encode() (string, error) {
	if len(a) == 0 {
		return "{}", nil
	}
	if len(a) > maxAttrCount {
		return "", fmt.Errorf("more than %d attributes", maxAttrCount)
	}
	keys := make([]string, 0, len(a))
	for k := range a {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if err := checkText("attribute name", k, 64); err != nil {
			return "", err
		}
		field := "attribute " + k
		switch v := a[k].(type) {
		case nil, bool, int, int32, int64, float64:
		case string:
			if err := checkText(field, v, maxAttrStringLen); err != nil {
				return "", err
			}
		case []string:
			if len(v) > maxAttrListLen {
				return "", fmt.Errorf("%s has more than %d entries", field, maxAttrListLen)
			}
			for _, s := range v {
				if err := checkText(field, s, maxAttrStringLen); err != nil {
					return "", err
				}
			}
		case []any: // the shape a []string has after a JSON round trip
			if len(v) > maxAttrListLen {
				return "", fmt.Errorf("%s has more than %d entries", field, maxAttrListLen)
			}
			for _, item := range v {
				s, ok := item.(string)
				if !ok {
					return "", fmt.Errorf("%s may hold strings only", field)
				}
				if err := checkText(field, s, maxAttrStringLen); err != nil {
					return "", err
				}
			}
		default:
			return "", fmt.Errorf("%s has unsupported type %T", field, v)
		}
	}
	b, err := json.Marshal(a)
	if err != nil {
		return "", fmt.Errorf("encode attributes: %w", err)
	}
	if len(b) > maxAttributesJSON {
		return "", fmt.Errorf("attributes exceed %d bytes", maxAttributesJSON)
	}
	return string(b), nil
}
