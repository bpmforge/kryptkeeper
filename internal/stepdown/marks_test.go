// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/db"
)

// A rotation of the narrow credential records "succeeded" on it. That is a
// login, not a renewal: it must not verify the step-down or open retire. The
// real version store and mark store run on a migrated database.
func TestRotatingTheNarrowCredentialDoesNotVerifyAStepdown(t *testing.T) {
	ctx := context.Background()
	conn, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "kk.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if err := db.RunMigrations(conn, "sqlite"); err != nil {
		t.Fatal(err)
	}
	f, _, obs, now := steppedDown(t)
	narrow := NarrowID(tTenant, tTarget, tAcct)
	if _, err := conn.Exec(`INSERT INTO outbound_credentials (id, name, credential_type, tenant, envelope, created_at, updated_at)
		VALUES (?, 'narrow', 'ssh_key', ?, 'sealed', 't', 't')`, narrow, tTenant); err != nil {
		t.Fatal(err)
	}
	versions := credversions.NewStore(conn, false)
	obs.Version, obs.Marks = versions, NewMarkStore(conn, false)
	*now = tNow.Add(time.Hour)
	// What access.credential.rotate writes when its verify passes.
	if err := versions.RecordResult(ctx, tTenant, narrow, credversions.ResultSucceeded); err != nil {
		t.Fatal(err)
	}
	if s := stateOf(t, obs); s.State != StateObserving {
		t.Fatalf("after a rotation: %+v", s)
	}
	r := newRetire(f, obs, now)
	if _, err := retirePlan(t, r); !errors.Is(err, ErrNotVerified) {
		t.Fatalf("retire after a rotation only: %v", err)
	}
	// A real renewal or deployment does verify, and the mark is idempotent.
	if err := obs.RecordOutcome(ctx, tTenant, tTarget, true, *now); err != nil {
		t.Fatal(err)
	}
	hs := stateOf(t, obs)
	if hs.State != StateVerified {
		t.Fatalf("after a real use: %+v", hs)
	}
	if err := obs.Marks.MarkVerified(ctx, tTenant, hs, *now); err != nil {
		t.Fatalf("second mark: %v", err)
	}
	if ok, err := obs.Marks.Verified(ctx, "other", hs); err != nil || ok {
		t.Fatalf("another tenant sees the mark: %v %v", ok, err)
	}
	if _, err := retirePlan(t, r); err != nil {
		t.Fatalf("retire after a real use: %v", err)
	}
}

// A privileged copy that expired (D-357) before any real use is not "retired".
func TestExpiredPrivilegedCopyOfAnUnprovenHostIsNotRetired(t *testing.T) {
	ctx := context.Background()
	f, _, obs, now := steppedDown(t)
	f.creds.meta[tPriv].BootstrapState = "expired"
	*now = tNow.Add(time.Hour)
	if s := stateOf(t, obs); s.State != StateExpiredUnverified {
		t.Fatalf("%+v", s)
	}
	// A failure has nothing to switch back to.
	if err := obs.RecordOutcome(ctx, tTenant, tTarget, false, *now); err != nil {
		t.Fatal(err)
	}
	if f.targets.t[tTarget].CredentialRef == tPriv {
		t.Fatal("switched back to an expired credential")
	}
	if s := stateOf(t, obs); s.State != StateExpiredUnverified {
		t.Fatalf("after a failure: %+v", s)
	}
	// A later real success proves the narrow account; the copy is simply gone.
	if err := obs.RecordOutcome(ctx, tTenant, tTarget, true, *now); err != nil {
		t.Fatal(err)
	}
	if s := stateOf(t, obs); s.State != StateRetired {
		t.Fatalf("after a success: %+v", s)
	}
}

func TestUnreadableMarkIsUnproven(t *testing.T) {
	_, _, obs, now := steppedDown(t)
	*now = tNow.Add(time.Hour)
	if err := obs.RecordOutcome(context.Background(), tTenant, tTarget, true, *now); err != nil {
		t.Fatal(err)
	}
	obs.Marks.(*fakeMarks).err = errors.New("database down")
	if s := stateOf(t, obs); s.State != StateObserving {
		t.Fatalf("%+v", s)
	}
}
