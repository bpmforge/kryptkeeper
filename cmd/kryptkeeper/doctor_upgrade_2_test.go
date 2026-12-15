// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	_ "modernc.org/sqlite"

	kkdb "kryptkeeper/internal/db"
	"kryptkeeper/internal/upgradecheck"
)

// A check that could not run exits 1 and is named, even with no findings.
func TestDoctorUpgradeNamesACheckThatCouldNotRun(t *testing.T) {
	d := doctorDeps{readiness: func() (*upgradecheck.Registry, func()) {
		reg := &upgradecheck.Registry{}
		reg.Register(upgradecheck.Check{ID: "broken_store", Title: "x", Action: "y",
			List: func(context.Context, upgradecheck.Scope) ([]upgradecheck.Item, error) { return nil, errors.New("down") }})
		return reg, func() {}
	}}
	var out bytes.Buffer
	if code := runDoctor([]string{"upgrade"}, &out, &bytes.Buffer{}, d); code != 1 || !strings.Contains(out.String(), "Could not run the broken_store check") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

// End to end on a database shaped like 1.7 (migrations rolled back to 000406),
// read through the environment exactly as the command does.
func TestDoctorUpgradeOnA17ShapedDatabase(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("KRYPTKEEPER_DATA_DIR", dir)
	t.Setenv("APP_CORE_DB_DSN", "")
	t.Setenv("APP_NOTIFICATION_PROVIDER", "db")
	db, err := sql.Open("sqlite", filepath.Join(dir, "kryptkeeper.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := kkdb.RunMigrations(db, "sqlite"); err != nil {
		t.Fatal(err)
	}
	if err := kkdb.RollbackMigration(db, "sqlite", 406); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO notification_rules (id, name, threshold_days, channel, target) VALUES ('r1', 'oncall', 30, 'plugin', 'kryptkeeper.opsgenie/cred-1')`); err != nil {
		t.Fatal(err)
	}
	before := schemaSnapshot(t, db)
	_ = db.Close()

	var out, errOut bytes.Buffer
	code := runDoctor([]string{"upgrade"}, &out, &errOut, defaultDoctorDeps())
	if code != 1 {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errOut.String())
	}
	for _, want := range []string{"marked channel_removed in 2.0", "- oncall", "To do: Create a replacement rule on Jira Service Management, PagerDuty or a webhook"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("missing %q in:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "Could not run") {
		t.Errorf("no check should be unchecked on a readable 1.7 database:\n%s", out.String())
	}

	// The command changes nothing: no migration ran, no table or column appeared.
	db, err = sql.Open("sqlite", filepath.Join(dir, "kryptkeeper.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if after := schemaSnapshot(t, db); after != before {
		t.Errorf("doctor upgrade changed the database schema:\nbefore: %s\nafter:  %s", before, after)
	}
	if _, err := db.Query(`SELECT channel_removed FROM notification_rules`); err == nil {
		t.Error("doctor upgrade applied migration 000410")
	}
}

// schemaSnapshot is every table, index and column definition plus the applied
// migration versions, as one comparable string.
func schemaSnapshot(t *testing.T, db *sql.DB) string {
	t.Helper()
	var b strings.Builder
	rows, err := db.Query(`SELECT name, COALESCE(sql, '') FROM sqlite_master ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var n, q string
		if err := rows.Scan(&n, &q); err != nil {
			t.Fatal(err)
		}
		b.WriteString(n + "=" + q + ";")
	}
	_ = rows.Close()
	var count int
	var maxVersion sql.NullInt64
	if err := db.QueryRow(`SELECT COUNT(*), MAX(version) FROM schema_migrations`).Scan(&count, &maxVersion); err == nil {
		b.WriteString(fmt.Sprintf("migrations=%d,max=%d", count, maxVersion.Int64))
	}
	return b.String()
}
