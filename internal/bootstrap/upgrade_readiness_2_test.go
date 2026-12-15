// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	kkdb "kryptkeeper/internal/db"
	"kryptkeeper/internal/upgradecheck"
)

// W47-13: each 2.0 readiness check on a seeded database. The 1.7 shape is the
// current schema rolled back to migration 000406, the last one 1.7 shipped.

func readinessDB(t *testing.T, rollbackTo int) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "ready.db"))
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	t.Cleanup(func() { _ = db.Close() })
	if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	if rollbackTo > 0 {
		if err := kkdb.RollbackMigration(db, "sqlite", rollbackTo); err != nil {
			t.Fatalf("rollback to %d: %v", rollbackTo, err)
		}
	}
	return db
}

func mustExec(t *testing.T, db *sql.DB, q string, args ...any) {
	t.Helper()
	if _, err := db.Exec(q, args...); err != nil {
		t.Fatalf("%s: %v", q, err)
	}
}

func findingNames(rep upgradecheck.Report, id string) string {
	for _, f := range rep.Findings {
		if f.ID == id {
			return strings.Join(f.Names, ",")
		}
	}
	return ""
}

func TestReadiness2On17ShapedDatabase(t *testing.T) {
	db := readinessDB(t, 406)
	mustExec(t, db, `INSERT INTO notification_rules (id, name, threshold_days, channel, target, tenant) VALUES
		('r1', 'oncall', 30, 'plugin', 'kryptkeeper.opsgenie/cred-1', 'acme'),
		('r2', 'chat', 30, 'plugin', 'kryptkeeper.teams/cred-2', 'acme'),
		('r3', 'mail', 30, 'email', 'ops@example.test', 'acme')`)
	today := time.Now().UTC().Format("2006-01-02")
	old := time.Now().UTC().AddDate(0, 0, -40).Format("2006-01-02")
	mustExec(t, db, `INSERT INTO key_inventory_route_calls (tenant, api_key_id, day, calls) VALUES
		('acme', 'kid-recent', ?, 4), ('acme', 'kid-old', ?, 9), ('', 'kid-default', ?, 1)`, today, old, today)

	s := upgradeReadinessSources{core: staticCoreDB(db, false)}
	rep := newUpgradeReadiness(s, time.Now).Run(context.Background(), upgradecheck.Scope{All: true})
	if len(rep.Unchecked) != 0 {
		t.Fatalf("unchecked on a 1.7 database: %v", rep.Unchecked)
	}
	if got := findingNames(rep, upgradecheck.IDChannelRemoved); got != "oncall" {
		t.Errorf("channel removed rules: %q", got)
	}
	if got := findingNames(rep, upgradecheck.IDKeyInventory); got != "kid-default,kid-recent" {
		t.Errorf("route callers: %q", got)
	}
	if got := findingNames(rep, upgradecheck.IDNoSecondAppr); got != "" {
		t.Errorf("a 1.7 database has no acting tables, so no tenant acts: %q", got)
	}
	if got := findingNames(rep, upgradecheck.IDActNoWriteCred); got != "" {
		t.Errorf("a 1.7 database has no act_enabled column: %q", got)
	}
	acme := newUpgradeReadiness(s, time.Now).Run(context.Background(), upgradecheck.Scope{Tenant: "acme"})
	if got := findingNames(acme, upgradecheck.IDKeyInventory); got != "kid-recent" {
		t.Errorf("tenant scope callers: %q", got)
	}
	def := newUpgradeReadiness(s, time.Now).Run(context.Background(), upgradecheck.Scope{Tenant: "default"})
	if got := findingNames(def, upgradecheck.IDKeyInventory); got != "kid-default" {
		t.Errorf("default tenant callers: %q", got)
	}
}

func TestReadiness2NoCallersOnACleanDatabase(t *testing.T) {
	db := readinessDB(t, 406)
	rep := newUpgradeReadiness(upgradeReadinessSources{core: staticCoreDB(db, false), notifications: readinessRules{}}, time.Now).
		Run(context.Background(), upgradecheck.Scope{All: true})
	if len(rep.Findings) != 0 || len(rep.Unchecked) != 0 {
		t.Fatalf("clean 1.7 database: %+v", rep)
	}
}

type readinessUsers struct {
	UserProvider
	users []UserRecord
	err   error
}

func (f readinessUsers) ListUsers(context.Context) ([]UserRecord, error) { return f.users, f.err }

func TestReadiness2ActionsNeedASecondApprover(t *testing.T) {
	t.Setenv("MULTI_TENANCY", "true")
	db := readinessDB(t, 0)
	store := NewActionSettingsStore(db, false)
	ctx := context.Background()
	for _, tn := range []string{"acme", "globex", "initech"} {
		if err := store.SetTenantEnabled(ctx, tn, true, "admin", "appr-1"); err != nil {
			t.Fatal(err)
		}
	}
	users := readinessUsers{users: []UserRecord{
		{ID: "u1", Role: "pki-admin", Status: "active", Tenant: "acme"},
		{ID: "u2", Role: "pki-viewer", Status: "active", Tenant: "acme"}, // cannot approve
		{ID: "u3", Role: "pki-admin", Status: "active", Tenant: "globex"},
		{ID: "u4", Role: "pki-operator", Status: "active", Tenant: "globex"},
		{ID: "u5", Role: "pki-operator", Status: "disabled", Tenant: "initech"}, // not active
		{ID: "u6", Role: "pki-admin", Status: "active", Tenant: "initech"},
	}}
	s := upgradeReadinessSources{core: staticCoreDB(db, false), users: users}
	rep := newUpgradeReadiness(s, time.Now).Run(ctx, upgradecheck.Scope{All: true})
	if got := findingNames(rep, upgradecheck.IDNoSecondAppr); got != "acme (1 approver),initech (1 approver)" {
		t.Errorf("no second approver: %q", got)
	}
	acme := newUpgradeReadiness(s, time.Now).Run(ctx, upgradecheck.Scope{Tenant: "acme"})
	if got := findingNames(acme, upgradecheck.IDNoSecondAppr); got != "acme (1 approver)" {
		t.Errorf("tenant scope: %q", got)
	}

	// A tenant with acting on and no approver at all still reads as a finding.
	s.users = readinessUsers{}
	rep = newUpgradeReadiness(s, time.Now).Run(ctx, upgradecheck.Scope{All: true})
	if got := findingNames(rep, upgradecheck.IDNoSecondAppr); !strings.Contains(got, "globex (0 approvers)") {
		t.Errorf("zero approvers: %q", got)
	}
}

func TestReadiness2ApproverCheckNamesItselfWhenUsersCannotBeRead(t *testing.T) {
	db := readinessDB(t, 0)
	if err := NewActionSettingsStore(db, false).SetTenantEnabled(context.Background(), "acme", true, "admin", "appr-1"); err != nil {
		t.Fatal(err)
	}
	for name, users := range map[string]UserProvider{"no directory": nil, "directory error": readinessUsers{err: errors.New("down")}} {
		rep := newUpgradeReadiness(upgradeReadinessSources{core: staticCoreDB(db, false), users: users}, time.Now).Run(context.Background(), upgradecheck.Scope{All: true})
		if !contains(rep.Unchecked, upgradecheck.IDNoSecondAppr) {
			t.Errorf("%s: unchecked = %v", name, rep.Unchecked)
		}
	}
	// With acting off everywhere the directory is not needed.
	off := readinessDB(t, 0)
	rep := newUpgradeReadiness(upgradeReadinessSources{core: staticCoreDB(off, false)}, time.Now).Run(context.Background(), upgradecheck.Scope{All: true})
	if contains(rep.Unchecked, upgradecheck.IDNoSecondAppr) {
		t.Errorf("acting off needs no directory: %v", rep.Unchecked)
	}
}

func hasID(list []string, id string) bool {
	for _, v := range list {
		if v == id {
			return true
		}
	}
	return false
}

func TestReadiness2ActSourceWithoutWriteCredential(t *testing.T) {
	db := readinessDB(t, 0)
	for _, r := range []struct{ id, tenant, ref string }{
		{"s1", "acme", ""}, {"s2", "acme", "write-1"}, {"s3", "globex", ""},
	} {
		mustExec(t, db, `INSERT INTO crypto_sources (id, tenant, provider, name, scope, credential_ref, created_at, updated_at, act_enabled, act_credential_ref)
			VALUES (?, ?, 'aws', ?, '{}', 'read-1', 't', 't', 1, ?)`, r.id, r.tenant, r.id, r.ref)
	}
	mustExec(t, db, `INSERT INTO crypto_sources (id, tenant, provider, name, scope, credential_ref, created_at, updated_at)
		VALUES ('s4', 'acme', 'aws', 's4', '{}', 'read-1', 't', 't')`) // acting off: not a finding
	s := upgradeReadinessSources{core: staticCoreDB(db, false)}
	rep := newUpgradeReadiness(s, time.Now).Run(context.Background(), upgradecheck.Scope{All: true})
	if got := findingNames(rep, upgradecheck.IDActNoWriteCred); got != "s1,s3" {
		t.Errorf("all: %q", got)
	}
	acme := newUpgradeReadiness(s, time.Now).Run(context.Background(), upgradecheck.Scope{Tenant: "acme"})
	if got := findingNames(acme, upgradecheck.IDActNoWriteCred); got != "s1" {
		t.Errorf("acme: %q", got)
	}
}

func TestReadiness2BrokenStoreIsNamedNotHidden(t *testing.T) {
	db := readinessDB(t, 0)
	_ = db.Close()
	rep := newUpgradeReadiness(upgradeReadinessSources{core: staticCoreDB(db, false), users: readinessUsers{}}, time.Now).Run(context.Background(), upgradecheck.Scope{All: true})
	want := []string{upgradecheck.IDChannelRemoved, upgradecheck.IDKeyInventory, upgradecheck.IDNoSecondAppr, upgradecheck.IDActNoWriteCred}
	for _, id := range want {
		if !contains(rep.Unchecked, id) {
			t.Errorf("%s not named as unchecked: %v", id, rep.Unchecked)
		}
	}
}

func TestReadiness2RulesFromTheProviderCarryTheMark(t *testing.T) {
	s := upgradeReadinessSources{notifications: readinessRules{rules: []NotificationRule{
		{Name: "marked", Channel: "plugin", Target: "kryptkeeper.pagerduty/x", Tenant: "acme", ChannelRemoved: true},
		{Name: "fine", Channel: "plugin", Target: "kryptkeeper.pagerduty/y", Tenant: "acme"},
	}}}
	refs, err := s.ruleRefs(context.Background())
	if err != nil || len(refs) != 2 || !refs[0].ChannelRemoved || refs[1].ChannelRemoved {
		t.Fatalf("%+v %v", refs, err)
	}
}

func TestWarnRemovedChannelRulesLogsOnceAndNeverDropsRules(t *testing.T) {
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	rules := readinessRules{rules: []NotificationRule{
		{Name: "a", Channel: "plugin", Target: "kryptkeeper.opsgenie/c1", ChannelRemoved: true},
		{Name: "b", Channel: "plugin", Target: "kryptkeeper.opsgenie/c2"}, // made after the migration
		{Name: "c", Channel: "email", Target: "x@example.test"},
	}}
	warnRemovedChannelRules(context.Background(), rules)
	out := buf.String()
	if strings.Count(out, "level=WARN") != 1 || !strings.Contains(out, "rules=2") || !strings.Contains(out, "PagerDuty") {
		t.Fatalf("log = %q", out)
	}
	buf.Reset()
	warnRemovedChannelRules(context.Background(), readinessRules{rules: []NotificationRule{{Name: "c", Channel: "email"}}})
	if buf.Len() != 0 {
		t.Fatalf("no removed rule, no warning: %q", buf.String())
	}
	if len(rules.rules) != 3 {
		t.Fatal("rules must be kept")
	}
}

func TestRemovedPluginIsRefusedAsRemovedNotUnknown(t *testing.T) {
	err := refuseRemovedPlugin("kryptkeeper.opsgenie")
	if !errors.Is(err, errPluginRemoved) || !strings.Contains(err.Error(), "removed in 2.0") {
		t.Fatalf("refuse = %v", err)
	}
	if refuseRemovedPlugin("kryptkeeper.pagerduty") != nil {
		t.Fatal("pagerduty is not removed")
	}
	if _, _, err := (&DeliveryPluginManager{}).Enabled(context.Background(), "kryptkeeper.opsgenie"); !errors.Is(err, errPluginRemoved) {
		t.Fatalf("a removed plugin must not run: %v", err)
	}
	if _, err := (&PluginCatalogue{}).Install(context.Background(), "kryptkeeper.opsgenie", "", "t"); !errors.Is(err, errPluginRemoved) {
		t.Fatalf("catalogue install: %v", err)
	}
}

func TestRuleItemShowsChannelRemoved(t *testing.T) {
	marked := toNotificationRuleItem(NotificationRule{ID: "r1", Channel: "plugin", Target: "kryptkeeper.opsgenie/c", ThresholdDays: 30}, nil)
	if !marked.ChannelRemoved {
		t.Error("a rule naming the removed plugin must read as channel_removed")
	}
	if toNotificationRuleItem(NotificationRule{ID: "r2", Channel: "plugin", Target: "kryptkeeper.pagerduty/c", ThresholdDays: 30}, nil).ChannelRemoved {
		t.Error("another plugin is not removed")
	}
	if !toNotificationRuleItem(NotificationRule{ID: "r3", Channel: "plugin", Target: "x/y", ThresholdDays: 30, ChannelRemoved: true}, nil).ChannelRemoved {
		t.Error("the migration's mark must show")
	}
}

// A hub with no plugin manager (delivery plugins off) still reads its core
// database: the checks open it from the environment, they are not left unchecked.
func TestReadiness2OpensCoreDBWithoutAPluginManager(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KRYPTKEEPER_DATA_DIR", dir)
	t.Setenv("APP_CORE_DB_DSN", "")
	seed, err := sql.Open("sqlite", filepath.Join(dir, "kryptkeeper.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := kkdb.RunMigrations(seed, "sqlite"); err != nil {
		t.Fatal(err)
	}
	mustExec(t, seed, `INSERT INTO key_inventory_route_calls (tenant, api_key_id, day, calls) VALUES ('acme', 'kid-1', ?, 2)`, time.Now().UTC().Format("2006-01-02"))
	_ = seed.Close()

	s := upgradeReadinessSources{core: readinessCoreDB(nil)}
	rep := newUpgradeReadiness(s, time.Now).Run(context.Background(), upgradecheck.Scope{All: true})
	if hasID(rep.Unchecked, upgradecheck.IDKeyInventory) || hasID(rep.Unchecked, upgradecheck.IDActNoWriteCred) {
		t.Fatalf("checks left unchecked without a plugin manager: %v", rep.Unchecked)
	}
	if got := findingNames(rep, upgradecheck.IDKeyInventory); got != "kid-1" {
		t.Errorf("route callers: %q", got)
	}
}
