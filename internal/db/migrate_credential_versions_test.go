// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package db

import (
	"database/sql"
	"testing"
)

// 000409 (W47-02): versioned credentials and rotation policy. The tables
// refuse a second occupant of a slot, an unknown status or result, and an
// empty envelope; the migration rolls back and re-applies.
func TestMigration000409_CredentialVersions(t *testing.T) {
	fingerprintEngines(t, func(t *testing.T, db *sql.DB, engine string) {
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("RunMigrations: %v", err)
		}
		const ver = `INSERT INTO credential_versions (tenant, ref, version, status, envelope, created_at, grace_expires_at)
			VALUES ('acme', ?, ?, ?, ?, 't', ?)`
		for _, c := range []struct {
			name string
			args []any
			ok   bool
		}{
			{"current", []any{"c1", 1, "current", "e1", ""}, true},
			{"second current", []any{"c1", 2, "current", "e2", ""}, false},
			{"pending", []any{"c1", 2, "pending", "e2", ""}, true},
			{"second pending", []any{"c1", 3, "pending", "e3", ""}, false},
			{"previous with grace", []any{"c1", 4, "previous", "e4", "2026-12-06T10:00:00Z"}, true},
			{"second previous", []any{"c1", 5, "previous", "e5", "2026-12-06T10:00:00Z"}, false},
			{"another credential", []any{"c2", 1, "current", "e1", ""}, true},
			{"unknown status", []any{"c3", 1, "retired", "e1", ""}, false},
			{"empty envelope", []any{"c3", 1, "current", "", ""}, false},
			{"zero version", []any{"c3", 0, "current", "e", ""}, false},
			{"grace on a current version", []any{"c3", 1, "current", "e", "2026-12-06T10:00:00Z"}, false},
		} {
			if err := execQ(db, engine, ver, c.args...); (err == nil) != c.ok {
				t.Errorf("%s: err=%v, want ok=%v", c.name, err, c.ok)
			}
		}

		const pol = `INSERT INTO rotation_policies (tenant, ref, max_age_days, last_result, updated_at) VALUES ('acme', ?, ?, ?, 't')`
		for _, c := range []struct {
			name string
			args []any
			ok   bool
		}{
			{"valid", []any{"c1", 30, "rolled_back"}, true},
			{"age zero", []any{"c2", 0, ""}, false},
			{"age too large", []any{"c2", 3651, ""}, false},
			{"free-text result", []any{"c2", 30, "worked"}, false},
		} {
			if err := execQ(db, engine, pol, c.args...); (err == nil) != c.ok {
				t.Errorf("%s: err=%v, want ok=%v", c.name, err, c.ok)
			}
		}
		if err := execQ(db, engine, `INSERT INTO rotation_policies (tenant, ref, updated_at) VALUES ('acme', 'c9', 't')`); err != nil {
			t.Fatal(err)
		}
		var days int
		var owner, result string
		if err := db.QueryRow(`SELECT max_age_days, owner, last_result FROM rotation_policies WHERE ref = 'c9'`).Scan(&days, &owner, &result); err != nil || days != 90 || owner != "" || result != "" {
			t.Errorf("policy defaults: %d %q %q %v", days, owner, result, err)
		}
		for _, ix := range []string{"idx_credential_versions_one_current", "idx_credential_versions_one_previous", "idx_credential_versions_one_pending"} {
			if !indexExists(db, engine, ix) {
				t.Errorf("index %s missing", ix)
			}
		}

		const mark = `INSERT INTO stepdown_verifications (tenant, run_id, target_id, narrow_ref, verified_at) VALUES ('acme', ?, 't1', 'n1', ?)`
		for _, c := range []struct {
			name string
			args []any
			ok   bool
		}{
			{"valid", []any{"r1", "t"}, true},
			{"same run twice", []any{"r1", "t"}, false},
			{"no run", []any{"", "t"}, false},
			{"no time", []any{"r2", ""}, false},
		} {
			if err := execQ(db, engine, mark, c.args...); (err == nil) != c.ok {
				t.Errorf("%s: err=%v, want ok=%v", c.name, err, c.ok)
			}
		}

		if err := RollbackMigration(db, engine, 408); err != nil {
			t.Fatalf("RollbackMigration: %v", err)
		}
		if cryptoTableExists(db, engine, "credential_versions") || cryptoTableExists(db, engine, "rotation_policies") ||
			cryptoTableExists(db, engine, "stepdown_verifications") {
			t.Error("tables survived rollback")
		}
		if !cryptoTableExists(db, engine, "action_tenant_settings") {
			t.Error("rollback went past 000408")
		}
		if err := RunMigrations(db, engine); err != nil {
			t.Fatalf("re-apply: %v", err)
		}
		if err := execQ(db, engine, ver, "c1", 1, "current", "e1", ""); err != nil {
			t.Errorf("insert after re-apply: %v", err)
		}
	})
}
