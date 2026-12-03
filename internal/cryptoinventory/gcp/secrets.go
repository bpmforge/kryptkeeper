// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"context"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
)

// SubtypeSecret is a Secret Manager secret. Only metadata is read (D-368):
// projects.secrets.list and projects.secrets.versions.list. The access method,
// which returns a payload, has no code path here.
const SubtypeSecret = "gcp-secret"

// ServiceSecretManager is opt-in: secretmanager.secrets.list and
// secretmanager.versions.list are permissions older sources were never given,
// and a refused call would make every run of such a source partial.
const ServiceSecretManager = "secretmanager"

// secretNameRe is a secret as Secret Manager names it, the project by number
// or id. The name goes into a URL path, so nothing else is accepted.
var secretNameRe = regexp.MustCompile(`^projects/[A-Za-z0-9_-]{1,64}/secrets/[A-Za-z0-9_-]{1,255}$`)

type secretCMEK struct {
	KMSKeyName string `json:"kmsKeyName"`
}

type secretResource struct {
	Name        string `json:"name"`
	CreateTime  string `json:"createTime"`
	ExpireTime  string `json:"expireTime"`
	Replication struct {
		Automatic *struct {
			CMEK *secretCMEK `json:"customerManagedEncryption"`
		} `json:"automatic"`
		UserManaged *struct {
			Replicas []struct {
				Location string      `json:"location"`
				CMEK     *secretCMEK `json:"customerManagedEncryption"`
			} `json:"replicas"`
		} `json:"userManaged"`
	} `json:"replication"`
	Topics   []struct{} `json:"topics"`
	Rotation *struct {
		NextRotationTime string `json:"nextRotationTime"`
		RotationPeriod   string `json:"rotationPeriod"`
	} `json:"rotation"`
}

type secretVersion struct {
	CreateTime string `json:"createTime"`
	State      string `json:"state"`
}

func (r *run) secretManager(ctx context.Context, s *session) error {
	type page struct {
		Secrets       []secretResource `json:"secrets"`
		NextPageToken string           `json:"nextPageToken"`
	}
	var failed error
	err := list(ctx, s, s.opts.SecretManagerBase, "/v1/projects/"+r.project+"/secrets", url.Values{"pageSize": {"250"}},
		func(p *page) string { return p.NextPageToken },
		func(p *page) {
			for _, sec := range p.Secrets {
				if !secretNameRe.MatchString(sec.Name) {
					continue
				}
				a := r.secretAsset(sec)
				versions, verr := r.secretVersions(ctx, s, sec.Name)
				switch {
				case verr == nil:
					applyVersions(&a, versions)
				case denied(verr):
					a.Attributes["unreadable"] = []string{"versions"}
				default:
					// Leaving the secret out keeps its stored facts: the run is partial.
					failed = verr
					continue
				}
				r.addSecret(a, sec)
			}
		})
	if err != nil {
		return err
	}
	return failed
}

func (r *run) secretVersions(ctx context.Context, s *session, name string) ([]secretVersion, error) {
	type page struct {
		Versions      []secretVersion `json:"versions"`
		NextPageToken string          `json:"nextPageToken"`
	}
	var out []secretVersion
	err := list(ctx, s, s.opts.SecretManagerBase, "/v1/"+name+"/versions", url.Values{"pageSize": {"250"}},
		func(p *page) string { return p.NextPageToken },
		func(p *page) { out = append(out, p.Versions...) })
	return out, err
}

// cmekKeys lists the customer-managed keys a secret's replication names.
func (sec secretResource) cmekKeys() []string {
	var keys []string
	if a := sec.Replication.Automatic; a != nil && a.CMEK != nil && a.CMEK.KMSKeyName != "" {
		keys = append(keys, keyOnly(a.CMEK.KMSKeyName))
	}
	if u := sec.Replication.UserManaged; u != nil {
		for _, rep := range u.Replicas {
			if rep.CMEK != nil && rep.CMEK.KMSKeyName != "" {
				keys = append(keys, keyOnly(rep.CMEK.KMSKeyName))
			}
		}
	}
	sort.Strings(keys)
	out := keys[:0]
	for i, k := range keys {
		if i == 0 || k != keys[i-1] {
			out = append(out, k)
		}
	}
	return out
}

func (r *run) secretAsset(sec secretResource) inv.Asset {
	a := inv.Asset{
		Kind: inv.KindSecret, NativeID: sec.Name, Name: lastSegment(sec.Name), Subtype: SubtypeSecret, State: "Enabled",
		Attributes: inv.Attributes{"topics_count": len(sec.Topics)},
	}
	setIf(a.Attributes, "created_at", sec.CreateTime)
	setIf(a.Attributes, "expires_at", sec.ExpireTime)
	switch {
	case sec.Replication.UserManaged != nil:
		a.Attributes["replication"] = "user_managed"
		var locs []string
		for _, rep := range sec.Replication.UserManaged.Replicas {
			if rep.Location != "" {
				locs = append(locs, rep.Location)
			}
		}
		a.Attributes["replica_locations"] = locs
	case sec.Replication.Automatic != nil:
		a.Attributes["replication"] = "automatic"
	}
	// Secret Manager rotation only publishes a reminder to a topic; it never
	// rotates the value. A secret with a schedule is marked rotating, but one
	// without is left unknown, so secret.rotation_disabled does not fire on
	// every Secret Manager secret (secret.stale still judges its age).
	if sec.Rotation != nil && (sec.Rotation.NextRotationTime != "" || sec.Rotation.RotationPeriod != "") {
		on := true
		a.RotationEnabled = &on
	}
	if sec.Rotation != nil {
		setIf(a.Attributes, "next_rotation_at", sec.Rotation.NextRotationTime)
		if days, ok := rotationDays(sec.Rotation.RotationPeriod); ok {
			a.RotationDays = &days
			a.Attributes["rotation_period_days"] = days
		}
	}
	return a
}

// applyVersions records version counts by state and the newest times. A
// destroyed version no longer holds data, so only the others count as the
// secret's latest value.
func applyVersions(a *inv.Asset, versions []secretVersion) {
	counts := map[string]int{}
	var newest, newestEnabled string
	var newestAt, newestEnabledAt time.Time
	for _, v := range versions {
		state := strings.ToLower(v.State)
		counts[state]++
		// Fractional precision differs between versions, so compare parsed times.
		at, err := time.Parse(time.RFC3339Nano, v.CreateTime)
		if err != nil {
			continue
		}
		if at.After(newestAt) {
			newest, newestAt = v.CreateTime, at
		}
		if state == "enabled" && at.After(newestEnabledAt) {
			newestEnabled, newestEnabledAt = v.CreateTime, at
		}
	}
	a.Attributes["version_count"] = len(versions)
	for _, st := range []string{"enabled", "disabled", "destroyed"} {
		a.Attributes["versions_"+st] = counts[st]
	}
	// last_changed_at is the name secret.stale reads.
	setIf(a.Attributes, "last_changed_at", newest)
	setIf(a.Attributes, "latest_enabled_version_at", newestEnabled)
	if len(versions) > 0 && counts["enabled"] == 0 {
		a.State = "NoEnabledVersion"
	}
}

// addSecret records the secret and links each customer-managed key that
// encrypts it to it.
func (r *run) addSecret(a inv.Asset, sec secretResource) {
	keys := sec.cmekKeys()
	if len(keys) == 0 {
		a.Encryption, a.Custody = inv.EncryptionProviderDefault, inv.CustodyProviderManaged
		r.add(a)
		return
	}
	a.Encryption = inv.EncryptionKMS
	a.Custody = r.custody[keys[0]]
	if a.Custody == "" {
		a.Custody = inv.CustodyCustomerManaged
	}
	a.Attributes["kms_keys"] = keys
	for _, k := range keys {
		r.result.Links = append(r.result.Links, inv.Link{From: inv.KeyEnd(k), Relation: inv.RelProtects,
			To: inv.Endpoint{Kind: a.Kind, NativeID: a.NativeID}})
	}
	r.add(a)
}
