// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"net/url"
	"strings"

	inv "kryptkeeper/internal/cryptoinventory"
)

const (
	storageAPI = "2023-01-01"
	computeAPI = "2023-04-02"
	sqlAPI     = "2021-11-01"
)

func resource(subtype, id, name, location string) inv.Asset {
	return inv.Asset{Kind: inv.KindResource, Subtype: subtype, NativeID: id, Name: name, Region: location, Attributes: inv.Attributes{}}
}

func providerManaged(a inv.Asset) inv.Asset {
	a.Encryption, a.Custody = inv.EncryptionProviderDefault, inv.CustodyProviderManaged
	return a
}

func unreadable(a inv.Asset, what string) inv.Asset {
	a.Encryption = inv.EncryptionUnknown
	a.Attributes["unreadable"] = []string{what}
	return a
}

// unresolvedKey records a resource protected by a key the source cannot name.
func unresolvedKey(a inv.Asset) inv.Asset {
	a.Encryption, a.Custody = inv.EncryptionKMS, inv.CustodyCustomerManaged
	a.Attributes["unreadable"] = []string{"key"}
	return a
}

// protectedBy marks a resource as encrypted with a Key Vault key and links the
// key to it. A key the run did not list becomes a placeholder in the store.
func (r *run) protectedBy(a inv.Asset, keyRef string) inv.Asset {
	native := keyNative(keyRef)
	a.Encryption = inv.EncryptionKMS
	a.Custody = r.keys[native]
	if a.Custody == "" {
		u, _ := url.Parse(native)
		host := ""
		if u != nil {
			host = u.Host
		}
		a.Custody = custodyFor("", host)
	}
	r.result.Links = append(r.result.Links, inv.Link{From: inv.KeyEnd(native), Relation: inv.RelProtects,
		To: inv.Endpoint{Kind: a.Kind, NativeID: a.NativeID}})
	return a
}

func (r *run) armList(ctx context.Context, provider, apiVersion string) (target, string, error) {
	t, err := r.armT(ctx)
	if err != nil {
		return target{}, "", err
	}
	return t, r.s.armURL("/subscriptions/"+url.PathEscape(r.sub)+"/providers/"+provider, apiVersion), nil
}

type storageAccount struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Location   string `json:"location"`
	Properties struct {
		Encryption struct {
			KeySource                       string `json:"keySource"`
			RequireInfrastructureEncryption *bool  `json:"requireInfrastructureEncryption"`
			KeyVaultProperties              struct {
				KeyName     string `json:"keyname"`
				KeyVaultURI string `json:"keyvaulturi"`
			} `json:"keyvaultproperties"`
		} `json:"encryption"`
	} `json:"properties"`
}

func (r *run) storage(ctx context.Context) error {
	t, first, err := r.armList(ctx, "Microsoft.Storage/storageAccounts", storageAPI)
	if err != nil {
		return err
	}
	accounts, err := list[storageAccount](ctx, r.s, t, first)
	for _, sa := range accounts {
		enc := sa.Properties.Encryption
		a := resource(SubtypeStorageAccount, sa.ID, sa.Name, sa.Location)
		switch strings.ToLower(enc.KeySource) {
		case "microsoft.storage":
			a = providerManaged(a)
		case "microsoft.keyvault":
			if uri, name := strings.TrimRight(enc.KeyVaultProperties.KeyVaultURI, "/"), enc.KeyVaultProperties.KeyName; uri != "" && name != "" {
				a = r.protectedBy(a, uri+"/keys/"+name)
			} else {
				a = unresolvedKey(a)
			}
		default:
			a = unreadable(a, "encryption")
		}
		if enc.RequireInfrastructureEncryption != nil {
			a.Attributes["infrastructure_encryption"] = *enc.RequireInfrastructureEncryption
			if *enc.RequireInfrastructureEncryption && a.Encryption != inv.EncryptionUnknown {
				a.Encryption = inv.EncryptionDSSE
			}
		}
		r.add(a)
	}
	return err
}

type encryptionSet struct {
	ID         string `json:"id"`
	Properties struct {
		ActiveKey struct {
			KeyURL string `json:"keyUrl"`
		} `json:"activeKey"`
	} `json:"properties"`
}

type managedDisk struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Location   string `json:"location"`
	Properties struct {
		DiskState  string `json:"diskState"`
		Encryption struct {
			Type                string `json:"type"`
			DiskEncryptionSetID string `json:"diskEncryptionSetId"`
		} `json:"encryption"`
	} `json:"properties"`
}

func (r *run) disks(ctx context.Context) error {
	t, setsURL, err := r.armList(ctx, "Microsoft.Compute/diskEncryptionSets", computeAPI)
	if err != nil {
		return err
	}
	// ARM ids differ in case between the set and the disk that names it.
	setKeys := map[string]string{}
	sets, err := list[encryptionSet](ctx, r.s, t, setsURL)
	for _, es := range sets {
		if es.Properties.ActiveKey.KeyURL != "" {
			setKeys[strings.ToLower(es.ID)] = es.Properties.ActiveKey.KeyURL
		}
	}
	if err != nil {
		// Disks that name a set are then unresolved, which they say themselves.
		r.fail("disks", "", err)
	}
	_, disksURL, err := r.armList(ctx, "Microsoft.Compute/disks", computeAPI)
	if err != nil {
		return err
	}
	disks, err := list[managedDisk](ctx, r.s, t, disksURL)
	for _, d := range disks {
		a := resource(SubtypeDisk, d.ID, d.Name, d.Location)
		a.State = d.Properties.DiskState
		switch d.Properties.Encryption.Type {
		case "EncryptionAtRestWithPlatformKey":
			a = providerManaged(a)
		case "EncryptionAtRestWithCustomerKey", "EncryptionAtRestWithPlatformAndCustomerKeys":
			set := d.Properties.Encryption.DiskEncryptionSetID
			a.Attributes["disk_encryption_set"] = set
			if key := setKeys[strings.ToLower(set)]; key != "" {
				a = r.protectedBy(a, key)
			} else {
				a = unresolvedKey(a)
			}
		default:
			a = unreadable(a, "encryption")
		}
		r.add(a)
	}
	return err
}

type sqlServer struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Location string `json:"location"`
}

type protector struct {
	Properties struct {
		ServerKeyType string `json:"serverKeyType"`
		URI           string `json:"uri"`
	} `json:"properties"`
}

func (r *run) sqlServers(ctx context.Context) error {
	t, first, err := r.armList(ctx, "Microsoft.Sql/servers", sqlAPI)
	if err != nil {
		return err
	}
	servers, err := list[sqlServer](ctx, r.s, t, first)
	failed := err
	for _, srv := range servers {
		a := resource(SubtypeSQLServer, srv.ID, srv.Name, srv.Location)
		if !strings.HasPrefix(srv.ID, "/") {
			failed = errForeignHost
			continue
		}
		var p protector
		perr := r.s.get(ctx, t, r.s.armURL(srv.ID+"/encryptionProtector/current", sqlAPI), &p)
		switch {
		case perr == nil:
		case status(perr) == 403:
			r.add(unreadable(a, "encryption"))
			continue
		default:
			failed = perr
			continue
		}
		switch strings.ToLower(p.Properties.ServerKeyType) {
		case "servicemanaged":
			a = providerManaged(a)
		case "azurekeyvault":
			if p.Properties.URI != "" {
				a = r.protectedBy(a, p.Properties.URI)
			} else {
				a = unresolvedKey(a)
			}
		default:
			a = unreadable(a, "encryption")
		}
		r.add(a)
	}
	return failed
}
