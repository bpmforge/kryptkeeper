// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"path"
	"sort"
	"strings"
)

// W43-09 (D-355, D-358): who reaches what. The graph is computed per tenant on
// request from the references that already exist (targets, discovered files,
// connectors, crypto sources). It stores nothing and carries metadata only: no
// type here has a field that could hold a secret, an envelope or a token, and
// a credential's payload is never resolved to build it.

// Item types in the graph.
const (
	AccessItemCertificate = "certificate"
	AccessItemTargetFile  = "target_file"
	AccessItemSSHKey      = "ssh_key"
	AccessItemCryptoAsset = "crypto_asset"
)

// Connector reference kinds.
const (
	AccessRefIssuer           = "issuer"
	AccessRefITSM             = "itsm"
	AccessRefSCEP             = "scep"
	AccessRefNotification     = "notification"
	AccessRefCredentialSource = "credential_source"
	AccessRefInventorySource  = "inventory_source"
	AccessRefKubeCluster      = "kube_cluster"
)

// Host platforms.
const (
	AccessPlatformLinux      = "linux"
	AccessPlatformWindows    = "windows"
	AccessPlatformKubernetes = "kubernetes"
	// AccessPlatformOther covers appliance, plugin and cloud install modes: the
	// account reaches a device or service, not a host the plan can tighten.
	AccessPlatformOther = "other"
)

// accessReadyPermissions are the Kryptkeeper permissions that let a person act
// on an item. certificate.renew and certificate.revoke are named by D-355; the
// vocabulary has no deployment permission today, so any permission that starts
// with "deploy" or "target." is also matched and will be picked up when one
// is added.
var accessRolePermissions = []string{"certificate.renew", "certificate.revoke"}

func isAccessRolePermission(p string) bool {
	for _, q := range accessRolePermissions {
		if p == q {
			return true
		}
	}
	return strings.HasPrefix(p, "deploy") || strings.HasPrefix(p, "target.")
}

// AccessAccount is one automation account (an outbound credential) and what it reaches.
type AccessAccount struct {
	CredentialID        string `json:"credential_id"`
	Name                string `json:"name"`
	Type                string `json:"type"`
	Tenant              string `json:"tenant"`
	Source              string `json:"source"`
	Privileged          bool   `json:"privileged"`
	PrivilegedReason    string `json:"privileged_reason,omitempty"`
	SecretChangedAt     string `json:"secret_changed_at,omitempty"`
	SecretChangedApprox bool   `json:"secret_changed_approx,omitempty"`
	LastUsedAt          string `json:"last_used_at,omitempty"`
	BootstrapState      string `json:"bootstrap_state,omitempty"`
	BootstrapExpiresAt  string `json:"bootstrap_expires_at,omitempty"`
	// CreatedAt and SourceDisabledConfirmedAt feed account findings (W43-11);
	// they stay off the wire until an API field is agreed.
	CreatedAt                 string               `json:"-"`
	SourceDisabledConfirmedAt string               `json:"-"`
	Hosts                     []AccessHost         `json:"hosts"`
	Connectors                []AccessConnectorRef `json:"connectors"`
	CryptoSources             []AccessSourceRef    `json:"crypto_sources"`
	ItemCount                 int                  `json:"item_count"`
}

// AccessHost is one managed target the account reaches.
type AccessHost struct {
	TargetID       string `json:"target_id"`
	TargetName     string `json:"target_name"`
	Host           string `json:"host"`
	Platform       string `json:"platform"`
	PrivilegeClass string `json:"privilege_class,omitempty"`
	PrivilegeMode  string `json:"privilege_mode,omitempty"`
	CheckedAt      string `json:"checked_at,omitempty"`
	// InstallMode and ServerType say whether the hub writes to the host (ssh) or
	// only scans it, and which server's reload command the helper needs.
	InstallMode string       `json:"install_mode,omitempty"`
	ServerType  string       `json:"server_type,omitempty"`
	Items       []AccessItem `json:"items"`
}

// AccessItem is one certificate, file, key or crypto asset an account can reach.
type AccessItem struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	Label       string `json:"label"`
	Path        string `json:"path,omitempty"`
	Owner       string `json:"owner,omitempty"`
	Group       string `json:"group,omitempty"`
	Mode        string `json:"mode,omitempty"`
	ServiceTech string `json:"service_tech,omitempty"`
	// ServiceName is the process name a scan tied to the file (nginx, java),
	// not an account. ServiceUID is the uid that process ran as when the scan
	// saw it; nil when no process was seen. Only the uid is safe to put in an
	// ACL: a Debian nginx runs as root and www-data, and has no nginx account.
	ServiceName string `json:"service_name,omitempty"`
	ServiceUID  *int   `json:"service_uid,omitempty"`
	// FileKeyProtection says how the file's private key or keystore is
	// protected (W44-13): facts only, never key material.
	FileKeyProtection
}

// AccessConnectorRef is a service the account logs in to; it reaches no item.
type AccessConnectorRef struct {
	Kind    string `json:"kind"`
	ID      string `json:"id"`
	Name    string `json:"name"`
	Purpose string `json:"purpose"`
}

// AccessSourceRef is a cloud crypto source the account reads.
type AccessSourceRef struct {
	SourceID   string `json:"source_id"`
	Provider   string `json:"provider"`
	Name       string `json:"name"`
	AssetCount int    `json:"asset_count"`
}

// ItemAccess is the by-item view: the accounts that reach it and the roles that act on it.
type ItemAccess struct {
	Item     AccessItem    `json:"item"`
	Accounts []ItemAccount `json:"accounts"`
	Roles    []RoleHolders `json:"roles"`
}

// ItemAccount is one account's route to an item.
type ItemAccount struct {
	CredentialID   string `json:"credential_id"`
	Name           string `json:"name"`
	TargetID       string `json:"target_id,omitempty"`
	PrivilegeClass string `json:"privilege_class,omitempty"`
}

// RoleHolders is a Kryptkeeper role that can renew, revoke or deploy in the tenant.
type RoleHolders struct {
	Role        string   `json:"role"`
	Permissions []string `json:"permissions"`
	UserCount   int      `json:"user_count"`
}

// AccessGraph is the computed graph for one tenant.
type AccessGraph struct {
	Tenant   string          `json:"tenant"`
	Accounts []AccessAccount `json:"accounts"`
	Items    []ItemAccess    `json:"items"`

	items map[string]int
}

// Rows the deps return. They are flat copies of store columns; none carries a secret.

// AccessTargetRow is a managed target.
type AccessTargetRow struct {
	ID, Name, Host, Tenant, InstallMode, InstallServerType, CredentialRef string
	LastPrivilegeClass, LastPrivilegeMode, LastPrivilegeCheckedAt         string
}

// AccessFileRow is a discovered file with the certificates found in it.
type AccessFileRow struct {
	ID, Tenant, TargetID, Host, Path, Kind, Owner, Group, Mode string
	ServiceTech, ServiceName                                   string
	ServiceUID                                                 *int
	Fingerprints                                               []string
	KeyProtection                                              FileKeyProtection
}

// AccessReferenceRow is one connector-like row that names a credential.
type AccessReferenceRow struct {
	Kind, ID, Name, Purpose, Tenant, CredentialRef string
	// SourceKind is set on credential_source rows: vault_kv2 or plugin.
	SourceKind string
}

// AccessCryptoSourceRow is a cloud crypto source and the assets it holds.
type AccessCryptoSourceRow struct {
	ID, Tenant, Provider, Name, CredentialRef string
	Assets                                    []AccessCryptoAssetRow
}

// AccessCryptoAssetRow is one inventoried cloud key or secret.
type AccessCryptoAssetRow struct{ ID, Name, Kind string }

// AccessSSHKeyRow is an SSH key found on a host.
type AccessSSHKeyRow struct{ Tenant, Host, Fingerprint, Path, Comment string }

// accessGraphDeps is the narrow set of store reads the graph needs. Every
// method takes the tenant so a SQL implementation can filter early;
// BuildAccessGraph filters again, so an implementation that ignores it cannot
// leak another tenant's rows into the result.
type accessGraphDeps interface {
	AccessCredentials(ctx context.Context, tenant string) ([]OutboundCredentialMeta, error)
	AccessTargets(ctx context.Context, tenant string) ([]AccessTargetRow, error)
	AccessFiles(ctx context.Context, tenant string) ([]AccessFileRow, error)
	AccessReferences(ctx context.Context, tenant string) ([]AccessReferenceRow, error)
	AccessCryptoSources(ctx context.Context, tenant string) ([]AccessCryptoSourceRow, error)
	AccessSSHKeys(ctx context.Context, tenant string) ([]AccessSSHKeyRow, error)
	AccessRoles(ctx context.Context, tenant string) ([]RoleHolders, error)
}

func accessPlatform(installMode, credentialType string) string {
	switch installMode {
	case "k8s":
		return AccessPlatformKubernetes
	case "iis", "sqlserver", "rdp", "exchange":
		return AccessPlatformWindows
	case "f5", "citrix", "cloud", "acme", "plugin", "keychain":
		return AccessPlatformOther
	}
	if credentialType == CredentialTypeWindowsPassword {
		return AccessPlatformWindows
	}
	return AccessPlatformLinux
}

func accessItemKey(itemType, id string) string { return itemType + "\x00" + id }

// BuildAccessGraph computes the graph for tenant. A row is used only when its
// own tenant equals tenant: a credential, target, file, connector or source in
// another tenant is never listed, even when it reaches the same host name.
func BuildAccessGraph(ctx context.Context, deps accessGraphDeps, tenant string) (AccessGraph, error) {
	tenant = normalizeTenant(tenant)
	g := AccessGraph{Tenant: tenant, Accounts: []AccessAccount{}, Items: []ItemAccess{}, items: map[string]int{}}

	creds, err := deps.AccessCredentials(ctx, tenant)
	if err != nil {
		return g, err
	}
	targets, err := deps.AccessTargets(ctx, tenant)
	if err != nil {
		return g, err
	}
	files, err := deps.AccessFiles(ctx, tenant)
	if err != nil {
		return g, err
	}
	refs, err := deps.AccessReferences(ctx, tenant)
	if err != nil {
		return g, err
	}
	csrcs, err := deps.AccessCryptoSources(ctx, tenant)
	if err != nil {
		return g, err
	}
	sshKeys, err := deps.AccessSSHKeys(ctx, tenant)
	if err != nil {
		return g, err
	}
	roles, err := deps.AccessRoles(ctx, tenant)
	if err != nil {
		return g, err
	}

	inTenant := func(t string) bool { return normalizeTenant(t) == tenant }

	sourceKinds := map[string]string{}
	for _, r := range refs {
		if r.Kind == AccessRefCredentialSource && inTenant(r.Tenant) {
			sourceKinds[r.ID] = r.SourceKind
		}
	}

	filesByTarget := map[string][]AccessFileRow{}
	filesByHost := map[string][]AccessFileRow{}
	for _, f := range files {
		if !inTenant(f.Tenant) {
			continue
		}
		if f.TargetID != "" {
			filesByTarget[f.TargetID] = append(filesByTarget[f.TargetID], f)
		} else {
			filesByHost[f.Host] = append(filesByHost[f.Host], f)
		}
	}
	sshByHost := map[string][]AccessSSHKeyRow{}
	for _, k := range sshKeys {
		if inTenant(k.Tenant) {
			sshByHost[k.Host] = append(sshByHost[k.Host], k)
		}
	}

	itemAccounts := map[string][]ItemAccount{}
	itemFirst := map[string]AccessItem{}
	addItem := func(it AccessItem, who ItemAccount) {
		k := accessItemKey(it.Type, it.ID)
		if _, ok := itemFirst[k]; !ok {
			itemFirst[k] = it
		}
		for _, have := range itemAccounts[k] {
			if have == who {
				return
			}
		}
		itemAccounts[k] = append(itemAccounts[k], who)
	}

	for _, c := range creds {
		if !inTenant(c.Tenant) {
			continue
		}
		acct := AccessAccount{
			CredentialID: c.ID, Name: c.Name, Type: c.CredentialType, Tenant: tenant, Source: "local",
			Privileged: c.Privileged, PrivilegedReason: c.PrivilegedReason,
			SecretChangedAt: c.SecretChangedAt, SecretChangedApprox: c.SecretChangedApprox, LastUsedAt: c.LastUsedAt,
			BootstrapState: c.BootstrapState, BootstrapExpiresAt: c.BootstrapExpiresAt,
			CreatedAt: c.CreatedAt, SourceDisabledConfirmedAt: c.SourceDisabledConfirmedAt,
			Hosts: []AccessHost{}, Connectors: []AccessConnectorRef{}, CryptoSources: []AccessSourceRef{},
		}
		if c.Source != "" && c.Source != "local" {
			acct.Source = c.Source
			if k := sourceKinds[c.SourceID]; k != "" {
				acct.Source = k
			}
		}
		distinct := map[string]bool{}

		for _, t := range targets {
			// Both ends must be in the tenant: a target in another tenant that
			// names this credential is not this tenant's reach.
			if t.CredentialRef != c.ID || !inTenant(t.Tenant) {
				continue
			}
			h := AccessHost{
				TargetID: t.ID, TargetName: t.Name, Host: t.Host, Platform: accessPlatform(t.InstallMode, c.CredentialType),
				PrivilegeClass: t.LastPrivilegeClass, PrivilegeMode: t.LastPrivilegeMode, CheckedAt: t.LastPrivilegeCheckedAt,
				InstallMode: t.InstallMode, ServerType: t.InstallServerType, Items: []AccessItem{},
			}
			hostFiles := append(append([]AccessFileRow{}, filesByTarget[t.ID]...), filesByHost[t.Host]...)
			seen := map[string]bool{}
			add := func(it AccessItem) {
				k := accessItemKey(it.Type, it.ID)
				if seen[k] {
					return
				}
				seen[k] = true
				h.Items = append(h.Items, it)
				distinct[k] = true
				addItem(it, ItemAccount{CredentialID: c.ID, Name: c.Name, TargetID: t.ID, PrivilegeClass: t.LastPrivilegeClass})
			}
			for _, f := range hostFiles {
				base := accessFileItem(f)
				for _, fp := range f.Fingerprints {
					it := base
					it.Type, it.ID, it.Label = AccessItemCertificate, fp, "certificate "+shortFingerprint(fp)+" in "+path.Base(f.Path)
					add(it)
				}
				if len(f.Fingerprints) == 0 || f.Kind == "key" || f.Kind == "jks" || f.Kind == "p12" {
					it := base
					it.Type, it.ID, it.Label = AccessItemTargetFile, f.ID, f.Kind+" "+path.Base(f.Path)
					add(it)
				}
			}
			for _, k := range sshByHost[t.Host] {
				add(AccessItem{Type: AccessItemSSHKey, ID: k.Fingerprint, Label: firstNonEmpty(k.Comment, "ssh key "+shortFingerprint(k.Fingerprint)), Path: k.Path})
			}
			sort.Slice(h.Items, func(i, j int) bool { return accessItemLess(h.Items[i], h.Items[j]) })
			acct.Hosts = append(acct.Hosts, h)
		}
		sort.Slice(acct.Hosts, func(i, j int) bool {
			if acct.Hosts[i].TargetName != acct.Hosts[j].TargetName {
				return acct.Hosts[i].TargetName < acct.Hosts[j].TargetName
			}
			return acct.Hosts[i].TargetID < acct.Hosts[j].TargetID
		})

		for _, r := range refs {
			if r.CredentialRef == c.ID && inTenant(r.Tenant) {
				acct.Connectors = append(acct.Connectors, AccessConnectorRef{Kind: r.Kind, ID: r.ID, Name: r.Name, Purpose: r.Purpose})
			}
		}
		sort.Slice(acct.Connectors, func(i, j int) bool {
			a, b := acct.Connectors[i], acct.Connectors[j]
			if a.Kind != b.Kind {
				return a.Kind < b.Kind
			}
			return a.ID < b.ID
		})

		for _, s := range csrcs {
			if s.CredentialRef != c.ID || !inTenant(s.Tenant) {
				continue
			}
			acct.CryptoSources = append(acct.CryptoSources, AccessSourceRef{SourceID: s.ID, Provider: s.Provider, Name: s.Name, AssetCount: len(s.Assets)})
			for _, a := range s.Assets {
				it := AccessItem{Type: AccessItemCryptoAsset, ID: a.ID, Label: firstNonEmpty(a.Name, a.ID), Path: s.Provider + "/" + s.Name}
				distinct[accessItemKey(it.Type, it.ID)] = true
				addItem(it, ItemAccount{CredentialID: c.ID, Name: c.Name, PrivilegeClass: "read_only"})
			}
		}
		sort.Slice(acct.CryptoSources, func(i, j int) bool { return acct.CryptoSources[i].SourceID < acct.CryptoSources[j].SourceID })

		acct.ItemCount = len(distinct)
		g.Accounts = append(g.Accounts, acct)
	}
	sort.Slice(g.Accounts, func(i, j int) bool {
		if g.Accounts[i].Name != g.Accounts[j].Name {
			return g.Accounts[i].Name < g.Accounts[j].Name
		}
		return g.Accounts[i].CredentialID < g.Accounts[j].CredentialID
	})

	holders := append([]RoleHolders{}, roles...)
	sort.Slice(holders, func(i, j int) bool { return holders[i].Role < holders[j].Role })
	keys := make([]string, 0, len(itemFirst))
	for k := range itemFirst {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		ia := ItemAccess{Item: itemFirst[k], Accounts: append([]ItemAccount{}, itemAccounts[k]...), Roles: []RoleHolders{}}
		sort.Slice(ia.Accounts, func(i, j int) bool {
			a, b := ia.Accounts[i], ia.Accounts[j]
			if a.CredentialID != b.CredentialID {
				return a.CredentialID < b.CredentialID
			}
			return a.TargetID < b.TargetID
		})
		if ia.Item.Type != AccessItemCryptoAsset {
			ia.Roles = holders
		}
		g.items[k] = len(g.Items)
		g.Items = append(g.Items, ia)
	}
	return g, nil
}

// ByAccount returns one account by credential id.
func (g AccessGraph) ByAccount(id string) (AccessAccount, bool) {
	for _, a := range g.Accounts {
		if a.CredentialID == id {
			return a, true
		}
	}
	return AccessAccount{}, false
}

// ByItem returns who reaches one item.
func (g AccessGraph) ByItem(itemType, id string) (ItemAccess, bool) {
	if i, ok := g.items[accessItemKey(itemType, id)]; ok {
		return g.Items[i], true
	}
	for _, it := range g.Items { // a graph rebuilt from JSON has no index
		if it.Item.Type == itemType && it.Item.ID == id {
			return it, true
		}
	}
	return ItemAccess{}, false
}

func accessFileItem(f AccessFileRow) AccessItem {
	return AccessItem{Path: f.Path, Owner: f.Owner, Group: f.Group, Mode: f.Mode, ServiceTech: f.ServiceTech, ServiceName: f.ServiceName, ServiceUID: f.ServiceUID, FileKeyProtection: f.KeyProtection}
}

func accessItemLess(a, b AccessItem) bool {
	if a.Type != b.Type {
		return a.Type < b.Type
	}
	return a.ID < b.ID
}

func shortFingerprint(fp string) string {
	if len(fp) > 12 {
		return fp[:12]
	}
	return fp
}
