// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"testing"
)

// 000410 (W47-11): every notification rule that names the removed Opsgenie
// plugin is marked channel_removed and kept; no other rule is touched.
func TestMigration000410_ChannelRemoved(t *testing.T) {
	fingerprintEngines(t, func(t *testing.T, db *sql.DB, engine string) {
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("RunMigrations: %v", err)
		}
		if err := RollbackMigration(db, engine, 409); err != nil {
			t.Fatalf("rollback to 409: %v", err)
		}
		const ins = `INSERT INTO notification_rules (id, name, threshold_days, channel, target, tenant) VALUES (?, ?, 30, ?, ?, ?)`
		for _, r := range [][]any{
			{"00000000-0000-0000-0000-000000000001", "oncall", "plugin", "kryptkeeper.opsgenie/cred-1", "acme"},
			{"00000000-0000-0000-0000-000000000002", "oncall-bare", "plugin", "kryptkeeper.opsgenie", ""},
			{"00000000-0000-0000-0000-000000000003", "pager", "plugin", "kryptkeeper.pagerduty/cred-2", "acme"},
			{"00000000-0000-0000-0000-000000000004", "lookalike", "plugin", "kryptkeeper.opsgenie-eu/cred-3", "acme"},
			{"00000000-0000-0000-0000-000000000005", "mail", "email", "kryptkeeper.opsgenie/cred-1", "acme"},
		} {
			if err := execQ(db, engine, ins, r...); err != nil {
				t.Fatalf("seed %v: %v", r[0], err)
			}
		}
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("apply 000410: %v", err)
		}
		rows, err := db.Query(`SELECT CAST(id AS TEXT), CASE WHEN channel_removed THEN 1 ELSE 0 END FROM notification_rules ORDER BY id`)
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]int{}
		for rows.Next() {
			var id string
			var v int
			if err := rows.Scan(&id, &v); err != nil {
				t.Fatal(err)
			}
			got[id] = v
		}
		_ = rows.Close()
		want := map[string]int{"00000000-0000-0000-0000-000000000001": 1, "00000000-0000-0000-0000-000000000002": 1, "00000000-0000-0000-0000-000000000003": 0, "00000000-0000-0000-0000-000000000004": 0, "00000000-0000-0000-0000-000000000005": 0}
		if len(got) != len(want) {
			t.Fatalf("rules kept: got %d rows, want %d", len(got), len(want))
		}
		for id, w := range want {
			if got[id] != w {
				t.Errorf("rule %s channel_removed = %d, want %d", id, got[id], w)
			}
		}
		var name string
		var enabled bool
		if err := db.QueryRow(`SELECT name, enabled FROM notification_rules WHERE id = '00000000-0000-0000-0000-000000000001'`).Scan(&name, &enabled); err != nil || name != "oncall" || !enabled {
			t.Errorf("marked rule must be kept as it was: %q %v %v", name, enabled, err)
		}

		if err := RollbackMigration(db, engine, 409); err != nil {
			t.Fatalf("rollback: %v", err)
		}
		if _, err := db.Query(`SELECT channel_removed FROM notification_rules`); err == nil {
			t.Error("channel_removed survived rollback")
		}
		var n int
		if err := db.QueryRow(`SELECT COUNT(*) FROM notification_rules`).Scan(&n); err != nil || n != 5 {
			t.Errorf("rollback dropped rules: %d %v", n, err)
		}
	})
}
