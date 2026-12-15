// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"time"

	"kryptkeeper/internal/upgradecheck"
)

// W47-13 (D-375, D-387): the sources of the 2.0 readiness checks. Each reads
// through the stores or one read-only query, never writes, and never returns a
// credential or a record body. A table or column a database has not got yet
// (a 1.7-shaped one, before the migrations of 1.8 to 2.0) means "nothing
// there"; a store that cannot be read is an error, so the report names the
// check as one that could not run.

// removedRouteDayLayout is how the use counter stores its UTC day.
const removedRouteDayLayout = "2006-01-02"

// coreDBRef is the core database handle the 2.0 checks read, opened on first
// use so a hub that never serves the readiness report never opens it.
type coreDBRef struct {
	once     sync.Once
	open     func() (*sql.DB, bool, error)
	db       *sql.DB
	postgres bool
	err      error
}

func staticCoreDB(db *sql.DB, postgres bool) *coreDBRef {
	if db == nil {
		return nil
	}
	return &coreDBRef{db: db, postgres: postgres, open: func() (*sql.DB, bool, error) { return db, postgres, nil }}
}

// readinessCoreDB uses the plugin manager's handle when the hub has one (it is
// the core database) and otherwise opens the core database from the
// environment on first use, without migrating it.
func readinessCoreDB(m *DeliveryPluginManager) *coreDBRef {
	if m != nil && m.db != nil {
		return staticCoreDB(m.db, m.postgres)
	}
	return &coreDBRef{open: OpenCoreDBNoMigrate}
}

func (c *coreDBRef) get() (*sql.DB, bool, error) {
	if c == nil {
		return nil, false, upgradecheck.ErrSourceUnavailable
	}
	c.once.Do(func() {
		if c.db == nil && c.open != nil {
			c.db, c.postgres, c.err = c.open()
		}
	})
	if c.err != nil || c.db == nil {
		return nil, false, fmt.Errorf("%w: core database: %v", upgradecheck.ErrSourceUnavailable, c.err)
	}
	return c.db, c.postgres, nil
}

func tableExists(ctx context.Context, db *sql.DB, postgres bool, name string) (bool, error) {
	var n int
	var err error
	if postgres {
		err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = current_schema() AND table_name = $1`, name).Scan(&n)
	} else {
		err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?`, name).Scan(&n)
	}
	return n > 0, err
}

func columnExists(ctx context.Context, db *sql.DB, postgres bool, table, column string) (bool, error) {
	var n int
	var err error
	if postgres {
		err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM information_schema.columns WHERE table_schema = current_schema() AND table_name = $1 AND column_name = $2`, table, column).Scan(&n)
	} else {
		err = db.QueryRowContext(ctx, `SELECT COUNT(*) FROM pragma_table_info(?) WHERE name = ?`, table, column).Scan(&n)
	}
	return n > 0, err
}

// ruleRefs reads the notification rules through the provider. When the
// provider fails and a database is open (a rules table without the 000410
// column, on a hub that has not migrated yet), it reads the table directly:
// the target still says which rules name the removed plugin.
func (s upgradeReadinessSources) ruleRefs(ctx context.Context) ([]upgradecheck.RuleRef, error) {
	if s.notifications == nil && s.core == nil {
		return nil, upgradecheck.ErrSourceUnavailable
	}
	if s.notifications != nil {
		rules, err := s.notifications.ListRules(ctx)
		if err == nil {
			out := make([]upgradecheck.RuleRef, 0, len(rules))
			for _, r := range rules {
				out = append(out, upgradecheck.RuleRef{Name: r.Name, Channel: r.Channel, Target: r.Target, Tenant: r.Tenant, ChannelRemoved: r.ChannelRemoved})
			}
			return out, nil
		}
		if s.core == nil {
			return nil, err
		}
	}
	return s.ruleRefsFromDB(ctx)
}

func (s upgradeReadinessSources) ruleRefsFromDB(ctx context.Context) ([]upgradecheck.RuleRef, error) {
	db, pg, err := s.core.get()
	if err != nil {
		return nil, err
	}
	if ok, err := tableExists(ctx, db, pg, "notification_rules"); err != nil || !ok {
		return nil, err
	}
	marked, err := columnExists(ctx, db, pg, "notification_rules", "channel_removed")
	if err != nil {
		return nil, err
	}
	col := "0"
	if marked {
		col = "channel_removed"
	}
	rows, err := db.QueryContext(ctx, `SELECT name, channel, target, COALESCE(tenant, ''), `+col+` FROM notification_rules`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []upgradecheck.RuleRef
	for rows.Next() {
		var r upgradecheck.RuleRef
		var flag any
		if err := rows.Scan(&r.Name, &r.Channel, &r.Target, &r.Tenant, &flag); err != nil {
			return nil, err
		}
		switch v := flag.(type) {
		case bool:
			r.ChannelRemoved = v
		case int64:
			r.ChannelRemoved = v == 1
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// keyCallers reads the route use counter table (kept by the route's own
// handler) for the last 30 days. A database without the table has never
// counted a call. The counter holds no key material, only the key's id.
func (s upgradeReadinessSources) keyCallers(ctx context.Context, scope upgradecheck.Scope, since time.Time) ([]upgradecheck.KeyCaller, error) {
	db, pg, err := s.core.get()
	if err != nil {
		return nil, err
	}
	if ok, err := tableExists(ctx, db, pg, "key_inventory_route_calls"); err != nil || !ok {
		return nil, err
	}
	query := `SELECT tenant, api_key_id FROM key_inventory_route_calls WHERE day >= ? AND calls > 0`
	args := []any{since.UTC().Format(removedRouteDayLayout)}
	if !scope.All {
		query += ` AND (tenant = ? OR (? = 'default' AND tenant = ''))`
		args = append(args, scope.Tenant, scope.Tenant)
	}
	if pg {
		query = rebindToDollar(query)
	}
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []upgradecheck.KeyCaller
	for rows.Next() {
		var c upgradecheck.KeyCaller
		if err := rows.Scan(&c.Tenant, &c.KeyID); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// actionTenants lists tenants that turned acting on, with the number of
// active users who can approve actions there. Without the acting tables
// (before 1.8) no tenant can have it on.
func (s upgradeReadinessSources) actionTenants(ctx context.Context) ([]upgradecheck.ActionTenant, error) {
	db, pg, err := s.core.get()
	if err != nil {
		return nil, err
	}
	if ok, err := tableExists(ctx, db, pg, "action_tenant_settings"); err != nil || !ok {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT tenant FROM action_tenant_settings WHERE enabled`)
	if err != nil {
		return nil, err
	}
	var enabled []string
	for rows.Next() {
		var t string
		if err := rows.Scan(&t); err != nil {
			_ = rows.Close()
			return nil, err
		}
		enabled = append(enabled, actionTenant(t))
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()
	if len(enabled) == 0 {
		return nil, nil
	}
	if s.users == nil {
		return nil, upgradecheck.ErrSourceUnavailable
	}
	all, err := s.users.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]upgradecheck.ActionTenant, 0, len(enabled))
	for _, tenant := range enabled {
		n := 0
		for _, u := range all {
			if u.Status != "active" || u.ID == bootstrapHuman {
				continue
			}
			if multiTenancyEnabled() && userTenant(u) != tenant {
				continue
			}
			if canApproveActions(u.Role) || roleHoldsPermission(s.roles, u.Role, "action.approve") {
				n++
			}
		}
		out = append(out, upgradecheck.ActionTenant{Tenant: tenant, Approvers: n})
	}
	return out, nil
}

// actSources lists sources with acting switched on and whether each holds a
// write credential reference. Without the column (before 1.8) none is on.
func (s upgradeReadinessSources) actSources(ctx context.Context) ([]upgradecheck.ActSourceRef, error) {
	db, pg, err := s.core.get()
	if err != nil {
		return nil, err
	}
	if ok, err := columnExists(ctx, db, pg, "crypto_sources", "act_enabled"); err != nil || !ok {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, `SELECT name, COALESCE(tenant, ''), COALESCE(act_credential_ref, '') FROM crypto_sources WHERE act_enabled`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []upgradecheck.ActSourceRef
	for rows.Next() {
		var r upgradecheck.ActSourceRef
		var ref string
		if err := rows.Scan(&r.Name, &r.Tenant, &ref); err != nil {
			return nil, err
		}
		r.HasWriteCredential = strings.TrimSpace(ref) != ""
		out = append(out, r)
	}
	return out, rows.Err()
}
