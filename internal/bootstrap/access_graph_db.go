// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"sort"
	"strings"
)

// dbAccessGraphDeps reads the graph's inputs from the hub database and the
// existing stores. It reads metadata columns only: outbound_credentials comes
// through OutboundCredentialStore.List (never Resolve), and no query touches an
// envelope column.
type dbAccessGraphDeps struct {
	db       *sql.DB
	postgres bool
	creds    OutboundCredentialStore
	users    UserProvider
	roles    *CustomRoleStore
	config   ConfigStore
}

func newDBAccessGraphDeps(db *sql.DB, postgres bool, creds OutboundCredentialStore, users UserProvider, roles *CustomRoleStore, config ConfigStore) *dbAccessGraphDeps {
	return &dbAccessGraphDeps{db: db, postgres: postgres, creds: creds, users: users, roles: roles, config: config}
}

func missingTable(err error) bool {
	if err == nil {
		return false
	}
	m := err.Error()
	return strings.Contains(m, "no such table") || strings.Contains(m, "does not exist") || strings.Contains(m, "no such column")
}

// query runs q and tolerates a database that predates the table.
func (d *dbAccessGraphDeps) query(ctx context.Context, q string, each func(*sql.Rows) error, args ...any) error {
	rows, err := d.db.QueryContext(ctx, dialectQuery(d.postgres, q), args...)
	if err != nil {
		if missingTable(err) {
			return nil
		}
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := each(rows); err != nil {
			return err
		}
	}
	err = rows.Err()
	if missingTable(err) {
		return nil
	}
	return err
}

// tenantClause matches a stored tenant, treating ” as the default tenant.
const tenantClause = `(tenant = ? OR (? = 'default' AND tenant = ''))`

func (d *dbAccessGraphDeps) AccessCredentials(ctx context.Context, _ string) ([]OutboundCredentialMeta, error) {
	return d.creds.List(ctx)
}

func (d *dbAccessGraphDeps) AccessTargets(ctx context.Context, tenant string) ([]AccessTargetRow, error) {
	var out []AccessTargetRow
	err := d.query(ctx, `SELECT id, name, host, COALESCE(tenant, ''), COALESCE(install_mode, ''), COALESCE(install_server_type, ''),
 COALESCE(credential_ref, ''), COALESCE(last_privilege_class, ''), COALESCE(last_privilege_mode, ''), COALESCE(last_privilege_checked_at, '')
 FROM managed_targets WHERE `+tenantClause, func(r *sql.Rows) error {
		var t AccessTargetRow
		if err := r.Scan(&t.ID, &t.Name, &t.Host, &t.Tenant, &t.InstallMode, &t.InstallServerType, &t.CredentialRef,
			&t.LastPrivilegeClass, &t.LastPrivilegeMode, &t.LastPrivilegeCheckedAt); err != nil {
			return err
		}
		out = append(out, t)
		return nil
	}, tenant, tenant)
	return out, err
}

func (d *dbAccessGraphDeps) AccessFiles(ctx context.Context, tenant string) ([]AccessFileRow, error) {
	var out []AccessFileRow
	idx := map[string]int{}
	err := d.query(ctx, `SELECT id, COALESCE(tenant, ''), COALESCE(target_id, ''), host, path, kind, COALESCE(owner_name, ''),
 COALESCE(group_name, ''), COALESCE(mode, ''), COALESCE(service_tech, ''), COALESCE(service_name, ''), service_uid,
 COALESCE(key_protection, ''), COALESCE(key_protection_detail, ''), COALESCE(keystore_protection, '')
 FROM discovered_files WHERE `+tenantClause, func(r *sql.Rows) error {
		var f AccessFileRow
		var uid sql.NullInt64
		var ks string
		if err := r.Scan(&f.ID, &f.Tenant, &f.TargetID, &f.Host, &f.Path, &f.Kind, &f.Owner, &f.Group, &f.Mode, &f.ServiceTech, &f.ServiceName, &uid,
			&f.KeyProtection.Protection, &f.KeyProtection.Detail, &ks); err != nil {
			return err
		}
		f.KeyProtection.Keystore = parseKeystoreProtection(ks)
		if uid.Valid {
			u := int(uid.Int64)
			f.ServiceUID = &u
		}
		idx[f.ID] = len(out)
		out = append(out, f)
		return nil
	}, tenant, tenant)
	if err != nil || len(out) == 0 {
		return out, err
	}
	err = d.query(ctx, `SELECT cf.file_id, cf.certificate_fingerprint FROM certificate_files cf
 JOIN discovered_files f ON f.id = cf.file_id WHERE `+strings.ReplaceAll(tenantClause, "tenant", "f.tenant"), func(r *sql.Rows) error {
		var id, fp string
		if err := r.Scan(&id, &fp); err != nil {
			return err
		}
		if i, ok := idx[id]; ok {
			out[i].Fingerprints = append(out[i].Fingerprints, fp)
		}
		return nil
	}, tenant, tenant)
	for i := range out {
		sort.Strings(out[i].Fingerprints)
	}
	return out, err
}

func (d *dbAccessGraphDeps) AccessReferences(ctx context.Context, tenant string) ([]AccessReferenceRow, error) {
	var out []AccessReferenceRow
	scan := func(kind string, purpose func(typ string) string) func(*sql.Rows) error {
		return func(r *sql.Rows) error {
			var id, name, typ, t, ref string
			if err := r.Scan(&id, &name, &typ, &t, &ref); err != nil {
				return err
			}
			row := AccessReferenceRow{Kind: kind, ID: id, Name: name, Purpose: purpose(typ), Tenant: t, CredentialRef: ref}
			if kind == AccessRefCredentialSource {
				row.SourceKind = typ
			}
			out = append(out, row)
			return nil
		}
	}
	for _, q := range []struct {
		sql     string
		kind    string
		purpose func(string) string
	}{
		{`SELECT id, name, type, COALESCE(tenant, ''), credential_ref FROM connectors WHERE credential_ref <> '' AND ` + tenantClause,
			AccessRefIssuer, func(t string) string { return "Authenticates to the " + t + " issuer connector" }},
		{`SELECT id, name, type, COALESCE(tenant, ''), credential_ref FROM inventory_sources WHERE credential_ref <> '' AND ` + tenantClause,
			AccessRefInventorySource, func(t string) string { return "Imports certificates from the " + t + " inventory source" }},
		{`SELECT id, name, kind, COALESCE(tenant, ''), credential_ref FROM itsm_connections WHERE credential_ref <> '' AND ` + tenantClause,
			AccessRefITSM, func(t string) string { return "Opens and updates " + t + " tickets" }},
		{`SELECT id, name, kind, COALESCE(tenant, ''), credential_ref FROM credential_sources WHERE credential_ref <> '' AND ` + tenantClause,
			AccessRefCredentialSource, func(t string) string { return "Logs in to the " + t + " credential source" }},
	} {
		if err := d.query(ctx, q.sql, scan(q.kind, q.purpose), tenant, tenant); err != nil {
			return nil, err
		}
	}
	// scep_labels has no tenant column: the label is global, so the row takes
	// the requested tenant and only shows on a credential that tenant owns.
	if err := d.query(ctx, `SELECT label, label, mode, CAST(? AS TEXT), credential_ref FROM scep_labels WHERE credential_ref <> ''`,
		scan(AccessRefSCEP, func(m string) string { return "Validates device challenges for the SCEP label (" + m + ")" }), tenant); err != nil {
		return nil, err
	}
	err := d.query(ctx, `SELECT CAST(id AS TEXT), name, target, COALESCE(tenant, ''), '' FROM notification_rules WHERE channel = 'plugin' AND `+tenantClause,
		func(r *sql.Rows) error {
			var id, name, target, t, unused string
			if err := r.Scan(&id, &name, &target, &t, &unused); err != nil {
				return err
			}
			plugin, ref, err := parsePluginTarget(target)
			if err != nil {
				return nil
			}
			out = append(out, AccessReferenceRow{Kind: AccessRefNotification, ID: id, Name: name, Tenant: t, CredentialRef: ref,
				Purpose: "Sends alerts through the " + plugin + " notification plugin"})
			return nil
		}, tenant, tenant)
	if err != nil {
		return nil, err
	}
	// The kube cluster list is one global config value; like scep it takes the
	// requested tenant and appears only on that tenant's own credentials.
	if d.config != nil {
		if entry, ok, err := d.config.Get(ctx, configKeyKubeClusters); err == nil && ok {
			if srcs, perr := parseKubeClusterSources(entry.Value); perr == nil {
				for _, s := range srcs {
					if s.CredentialRef != "" {
						out = append(out, AccessReferenceRow{Kind: AccessRefKubeCluster, ID: s.Name, Name: s.Name, Tenant: tenant, CredentialRef: s.CredentialRef,
							Purpose: "Reads and pushes Secrets in the " + s.Name + " cluster"})
					}
				}
			}
		}
	}
	return out, nil
}

func (d *dbAccessGraphDeps) AccessCryptoSources(ctx context.Context, tenant string) ([]AccessCryptoSourceRow, error) {
	var out []AccessCryptoSourceRow
	err := d.query(ctx, `SELECT id, COALESCE(tenant, ''), provider, name, credential_ref FROM crypto_sources WHERE credential_ref <> '' AND `+tenantClause,
		func(r *sql.Rows) error {
			var s AccessCryptoSourceRow
			if err := r.Scan(&s.ID, &s.Tenant, &s.Provider, &s.Name, &s.CredentialRef); err != nil {
				return err
			}
			out = append(out, s)
			return nil
		}, tenant, tenant)
	if err != nil {
		return nil, err
	}
	for i := range out {
		src := out[i].ID
		if err := d.query(ctx, `SELECT id, name, kind FROM crypto_assets WHERE source_id = ? AND currently_active AND `+tenantClause, func(r *sql.Rows) error {
			var a AccessCryptoAssetRow
			if err := r.Scan(&a.ID, &a.Name, &a.Kind); err != nil {
				return err
			}
			out[i].Assets = append(out[i].Assets, a)
			return nil
		}, src, tenant, tenant); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// AccessSSHKeys returns nothing: the only SSH key inventory (sshkeys.Shared)
// is in-memory, unpopulated in production and carries no tenant, so listing it
// here could show one tenant's keys to another.
func (d *dbAccessGraphDeps) AccessSSHKeys(context.Context, string) ([]AccessSSHKeyRow, error) {
	return nil, nil
}

func (d *dbAccessGraphDeps) AccessRoles(ctx context.Context, tenant string) ([]RoleHolders, error) {
	if d.users == nil {
		return nil, nil
	}
	users, err := d.users.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	counts := map[string]int{}
	for _, u := range users {
		if u.Status == "active" && userTenant(u) == tenant {
			counts[u.Role]++
		}
	}
	var out []RoleHolders
	for role, n := range counts {
		var perms []string
		if fixed := fixedRolePermissions(role); fixed != nil {
			perms = fixed
		} else if d.roles != nil {
			if cr, found, err := d.roles.GetRole(role); err == nil && found {
				perms = cr.Permissions
			}
		}
		var held []string
		for _, p := range perms {
			if isAccessRolePermission(p) {
				held = append(held, p)
			}
		}
		if len(held) == 0 {
			continue
		}
		sort.Strings(held)
		out = append(out, RoleHolders{Role: role, Permissions: held, UserCount: n})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Role < out[j].Role })
	return out, nil
}
