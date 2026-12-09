// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credversions

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

// W47-14: adversarial tests of the version store that rotation and step-down
// stand on. The store must never leave a credential without a current version,
// never act across tenants and never print or store a value it was given.

func versionStates(t *testing.T, e *env, tenant string) string {
	t.Helper()
	vs, err := e.s.Versions(context.Background(), tenant, "c1")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for _, v := range vs {
		b.WriteString(string(v.Status) + ":" + v.Envelope + ";")
	}
	return b.String()
}

// Every call made by another tenant, on a credential it does not own, fails
// and leaves the owner's versions and policy exactly as they were.
func TestSecurityCrossTenantCallsChangeNothing(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", sealed(t)); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.Switch(ctx, tenantA, "c1", time.Hour); err != nil {
			t.Fatal(err)
		}
		if err := e.s.MarkVerified(ctx, tenantA, "c1"); err != nil {
			t.Fatal(err)
		}
		e.clk.add(2 * time.Hour)
		before := versionStates(t, e, tenantA)
		policyBefore, _ := e.s.GetPolicy(ctx, tenantA, "c1")

		calls := map[string]func() error{
			"BeginRotation": func() error { _, err := e.s.BeginRotation(ctx, tenantB, "c1", sealed(t)); return err },
			"Switch":        func() error { _, err := e.s.Switch(ctx, tenantB, "c1", 0); return err },
			"SwitchBack":    func() error { _, err := e.s.SwitchBack(ctx, tenantB, "c1"); return err },
			"MarkVerified":  func() error { return e.s.MarkVerified(ctx, tenantB, "c1") },
			"Abort":         func() error { return e.s.Abort(ctx, tenantB, "c1") },
			"Purge":         func() error { return e.s.Purge(ctx, tenantB, "c1") },
			"SetPolicy":     func() error { _, err := e.s.SetPolicy(ctx, tenantB, "c1", 1, "mallory"); return err },
			"RecordResult":  func() error { return e.s.RecordResult(ctx, tenantB, "c1", ResultFailed) },
			"Current":       func() error { _, err := e.s.Current(ctx, tenantB, "c1"); return err },
			"GetPolicy":     func() error { _, err := e.s.GetPolicy(ctx, tenantB, "c1"); return err },
		}
		for name, call := range calls {
			if err := call(); err == nil {
				t.Errorf("%s succeeded for another tenant", name)
			}
		}
		if vs, err := e.s.Versions(ctx, tenantB, "c1"); err != nil || len(vs) != 0 {
			t.Errorf("another tenant lists %d versions (%v)", len(vs), err)
		}
		if got := versionStates(t, e, tenantA); got != before {
			t.Fatal("another tenant's call changed the owner's versions")
		}
		if p, _ := e.s.GetPolicy(ctx, tenantA, "c1"); p != policyBefore {
			t.Fatalf("another tenant changed the policy: %+v", p)
		}
	})
}

// Hostile tenant and ref values are data: quotes, comment markers, wildcards
// and control characters match nothing and change nothing.
func TestSecurityHostileIdentifiersMatchNothing(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		before := versionStates(t, e, tenantA)
		refs := []string{"c1' OR '1'='1", "c1'; DELETE FROM credential_versions; --", "%", "c%", "c_", "c1\x00", "c1\n", "", strings.Repeat("c", 5000)}
		tenants := []string{tenantA, "' OR tenant <> '", "%", ""}
		for _, id := range refs {
			for _, tn := range tenants {
				if _, err := e.s.BeginRotation(ctx, tn, id, sealed(t)); err == nil {
					t.Fatalf("rotation began for tenant %q ref %.20q", tn, id)
				}
				_ = e.s.Abort(ctx, tn, id)
				_ = e.s.Purge(ctx, tn, id)
				_, _ = e.s.SwitchBack(ctx, tn, id)
			}
		}
		if got := versionStates(t, e, tenantA); got != before {
			t.Fatal("a hostile identifier changed a real credential's versions")
		}
		if _, err := e.s.Current(ctx, tenantA, "c1"); err != nil {
			t.Fatalf("the credential is damaged: %v", err)
		}
	})
}

// The policy writes refuse hostile owners and out-of-range ages, and what is
// stored comes back as plain data.
func TestSecurityPolicyInputIsBounded(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		for _, bad := range []struct {
			days  int
			owner string
		}{{-1, ""}, {3651, ""}, {1 << 30, ""}, {30, "a\x00b"}, {30, "a\nb"}, {30, "a\x7fb"}, {30, strings.Repeat("x", 1000)}} {
			if _, err := e.s.SetPolicy(ctx, tenantA, "c1", bad.days, bad.owner); !errors.Is(err, ErrInvalidPolicy) {
				t.Errorf("days %d owner %.10q: %v", bad.days, bad.owner, err)
			}
		}
		const hostile = `bob'); DELETE FROM rotation_policies; --`
		p, err := e.s.SetPolicy(ctx, tenantA, "c1", 30, hostile)
		if err != nil || p.Owner != hostile {
			t.Fatalf("a quoted owner was altered or refused: %+v %v", p, err)
		}
		if err := e.s.RecordResult(ctx, tenantA, "c1", Result("succeeded'; --")); !errors.Is(err, ErrInvalidPolicy) {
			t.Errorf("an unknown result was accepted: %v", err)
		}
	})
}

// However the calls come, the credential always has a current version, the
// previous version is not dropped before it is verified and its grace has
// passed, and an empty slot is refused, not filled.
func TestSecurityNoSequenceOfCallsLeavesNoCurrent(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		e := newEnv(t, db, pg)
		check := func(step string) {
			t.Helper()
			if _, err := e.s.Current(ctx, tenantA, "c1"); err != nil {
				t.Fatalf("after %s the credential has no current version: %v", step, err)
			}
		}
		_, _ = e.s.Switch(ctx, tenantA, "c1", time.Hour)
		check("Switch with nothing pending")
		_, _ = e.s.SwitchBack(ctx, tenantA, "c1")
		check("SwitchBack with nothing previous")
		_ = e.s.Purge(ctx, tenantA, "c1")
		_ = e.s.Abort(ctx, tenantA, "c1")
		check("Purge and Abort on an empty history")

		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", sealed(t)); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", sealed(t)); err == nil {
			t.Error("a second pending version replaced the first")
		}
		if _, err := e.s.Switch(ctx, tenantA, "c1", time.Hour); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.Switch(ctx, tenantA, "c1", time.Hour); err == nil {
			t.Error("a second Switch had nothing to switch and succeeded")
		}
		check("double Switch")
		if err := e.s.Purge(ctx, tenantA, "c1"); !errors.Is(err, ErrNotVerified) {
			t.Fatalf("purge of an unverified current: %v", err)
		}
		if err := e.s.MarkVerified(ctx, tenantA, "c1"); err != nil {
			t.Fatal(err)
		}
		if err := e.s.Purge(ctx, tenantA, "c1"); !errors.Is(err, ErrGraceActive) {
			t.Fatalf("purge inside the grace period: %v", err)
		}
		if n, err := e.s.PurgeDue(ctx); err != nil || n != 0 {
			t.Fatalf("the sweep dropped %d versions inside the grace period (%v)", n, err)
		}
		if got := strings.Count(versionStates(t, e, tenantA), ";"); got != 2 {
			t.Fatalf("%d versions, want current and previous", got)
		}
		if _, err := e.s.SwitchBack(ctx, tenantA, "c1"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.s.SwitchBack(ctx, tenantA, "c1"); !errors.Is(err, ErrNoPrevious) {
			t.Fatalf("second SwitchBack: %v", err)
		}
		mustCurrent(t, e, e.base)
		check("SwitchBack twice")
	})
}

// The sealed envelope and the value of a rejected one never reach an error.
func TestSecurityErrorsNeverCarryEnvelopes(t *testing.T) {
	forEachEngine(t, func(t *testing.T, db *sql.DB, pg bool) {
		ctx := context.Background()
		const marker = "PLANTED-ENVELOPE-MARKER-71c2"
		e := newEnv(t, db, pg, WithEnvelopeCheck(func(env string) error { return errors.New("bad " + env + marker) }))
		var all []error
		_, err := e.s.BeginRotation(ctx, tenantA, "c1", marker)
		all = append(all, err)
		_, err = e.s.BeginRotation(ctx, tenantB, "c1", marker)
		all = append(all, err)
		e.s = NewStore(db, pg, WithClock(e.clk.now))
		good := sealed(t)
		if _, err := e.s.BeginRotation(ctx, tenantA, "c1", good); err != nil {
			t.Fatal(err)
		}
		_, err = e.s.BeginRotation(ctx, tenantA, "c1", good)
		all = append(all, err)
		all = append(all, e.s.Purge(ctx, tenantA, "c1"))
		for i, err := range all {
			if err == nil {
				continue
			}
			if s := err.Error(); strings.Contains(s, marker) || strings.Contains(s, good) || strings.Contains(s, e.base) {
				t.Errorf("error %d carries an envelope: %v", i, err)
			}
		}
	})
}
