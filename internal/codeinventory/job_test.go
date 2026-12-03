// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codeinventory

import (
	"context"
	"errors"
	"testing"
	"time"
)

func jobEnv(t *testing.T, e *env) (*ConnectionStore, *JobStore, Connection) {
	t.Helper()
	cs := NewConnectionStore(e.db, e.postgres)
	c, err := cs.Create(context.Background(), "A", validConn("c"), t0)
	if err != nil {
		t.Fatal(err)
	}
	return cs, NewJobStore(e.db, e.postgres), c
}

func TestJobLifecycle(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		_, js, c := jobEnv(t, e)
		j, err := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID, Repo: "acme/x"}, t0)
		if err != nil || j.Status != JobQueued || j.StartedAt != "" || j.SourceID != "" {
			t.Fatalf("enqueue: %+v %v", j, err)
		}
		cl, err := js.Claim(ctx, t0.Add(time.Minute))
		if err != nil || cl.ID != j.ID || cl.Status != JobRunning || cl.StartedAt == "" || cl.Tenant != "A" {
			t.Fatalf("claim: %+v %v", cl, err)
		}
		if _, err := js.Claim(ctx, t0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("empty queue: %v", err)
		}
		if err := js.MarkRunning(ctx, "A", j.ID, t0); !errors.Is(err, ErrJobState) {
			t.Fatalf("running job re-marked: %v", err)
		}
		fin := FinishInput{Status: JobOK, Commit: "abc123", SourceID: "src", ScannerVersion: "1.7.0", RulesetVersion: "r9",
			Counts: JobCounts{Files: 12, Bytes: 5 << 32, SkippedLinks: 1, SkippedSpecial: 2, SkippedLarge: 3, Submodules: 4, LFSPointers: 5, Findings: 6}}
		if err := js.Finish(ctx, "A", j.ID, fin, t0.Add(2*time.Minute)); err != nil {
			t.Fatal(err)
		}
		g, _ := js.Get(ctx, "A", j.ID)
		if g.Status != JobOK || g.Commit != "abc123" || g.SourceID != "src" || g.Bytes != 5<<32 || g.LFSPointers != 5 || g.Findings != 6 || g.FinishedAt == "" {
			t.Fatalf("finished job: %+v", g)
		}
		if err := js.Finish(ctx, "A", j.ID, fin, t0); !errors.Is(err, ErrJobState) {
			t.Fatalf("finishing twice: %v", err)
		}
	})
}

func TestJobFinishValidationAndUnchanged(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		_, js, c := jobEnv(t, e)
		j, _ := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID, Repo: "acme/x"}, t0)
		for name, in := range map[string]FinishInput{
			"queued is not terminal":   {Status: JobQueued},
			"failed needs class":       {Status: JobFailed},
			"ok must not carry class":  {Status: JobOK, ErrorClass: "auth"},
			"class shape":              {Status: JobFailed, ErrorClass: "Bad Class"},
			"negative count":           {Status: JobOK, Counts: JobCounts{Files: -1}},
			"control chars in version": {Status: JobOK, ScannerVersion: "1\n2"},
		} {
			if err := js.Finish(ctx, "A", j.ID, in, t0); !errors.Is(err, ErrInvalidJob) {
				t.Errorf("%s: %v", name, err)
			}
		}
		// ok needs a running job; unchanged may close a queued one
		if err := js.Finish(ctx, "A", j.ID, FinishInput{Status: JobOK}, t0); !errors.Is(err, ErrJobState) {
			t.Fatalf("ok on queued: %v", err)
		}
		if err := js.Finish(ctx, "A", j.ID, FinishInput{Status: JobUnchanged, Commit: "abc"}, t0); err != nil {
			t.Fatal(err)
		}
		if err := js.Finish(ctx, "A", "nope", FinishInput{Status: JobUnchanged}, t0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unknown job: %v", err)
		}
	})
}

func TestClaimIsOldestFirstAndSingleUse(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		cs, js, c := jobEnv(t, e)
		cB, _ := cs.Create(ctx, "B", validConn("cb"), t0)
		late, _ := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID, Repo: "acme/late"}, t0.Add(time.Hour))
		early, _ := js.Enqueue(ctx, "B", JobInput{ConnectionID: cB.ID, Repo: "acme/early"}, t0)
		first, err := js.Claim(ctx, t0)
		if err != nil || first.ID != early.ID || first.Tenant != "B" {
			t.Fatalf("first claim: %+v %v", first, err)
		}
		second, err := js.Claim(ctx, t0)
		if err != nil || second.ID != late.ID {
			t.Fatalf("second claim: %+v %v", second, err)
		}
	})
}

func TestJobTenantIsolation(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		_, js, c := jobEnv(t, e)
		j, _ := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID, Repo: "acme/x"}, t0)
		if _, err := js.Get(ctx, "B", j.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("B read A's job: %v", err)
		}
		if err := js.MarkRunning(ctx, "B", j.ID, t0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("B started A's job: %v", err)
		}
		if err := js.Finish(ctx, "B", j.ID, FinishInput{Status: JobUnchanged}, t0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("B finished A's job: %v", err)
		}
		if l, _ := js.List(ctx, "B", JobFilter{}); len(l) != 0 {
			t.Fatalf("B lists A's jobs: %v", l)
		}
		if cc, _ := js.CountByErrorClass(ctx, "B", t0.Add(-time.Hour)); len(cc) != 0 {
			t.Fatalf("B counts A's failures: %v", cc)
		}
		g, _ := js.Get(ctx, "A", j.ID)
		if g.Status != JobQueued {
			t.Fatalf("A's job changed: %+v", g)
		}
	})
}

func TestJobListFiltersAndClassCounts(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		_, js, c := jobEnv(t, e)
		mk := func(repo string, at time.Time, in *FinishInput) {
			j, err := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID, Repo: repo}, at)
			if err != nil {
				t.Fatal(err)
			}
			if in == nil {
				return
			}
			if in.Status != JobUnchanged {
				if err := js.MarkRunning(ctx, "A", j.ID, at); err != nil {
					t.Fatal(err)
				}
			}
			if err := js.Finish(ctx, "A", j.ID, *in, at); err != nil {
				t.Fatal(err)
			}
		}
		mk("acme/a", t0, &FinishInput{Status: JobFailed, ErrorClass: "too_large"})
		mk("acme/b", t0.Add(time.Minute), &FinishInput{Status: JobFailed, ErrorClass: "too_large"})
		mk("acme/c", t0.Add(2*time.Minute), &FinishInput{Status: JobFailed, ErrorClass: "scan_timeout"})
		mk("acme/a", t0.Add(3*time.Minute), &FinishInput{Status: JobOK})
		mk("acme/d", t0.Add(4*time.Minute), nil)

		all, _ := js.List(ctx, "A", JobFilter{})
		if len(all) != 5 || all[0].Repo != "acme/d" {
			t.Fatalf("newest first: %+v", all)
		}
		for name, tc := range map[string]struct {
			f    JobFilter
			want int
		}{
			"status":     {JobFilter{Status: JobFailed}, 3},
			"class":      {JobFilter{ErrorClass: "too_large"}, 2},
			"repo":       {JobFilter{Repo: "acme/a"}, 2},
			"connection": {JobFilter{ConnectionID: "nope"}, 0},
			"since":      {JobFilter{Since: t0.Add(2 * time.Minute)}, 3},
			"limit":      {JobFilter{Limit: 2}, 2},
		} {
			if l, err := js.List(ctx, "A", tc.f); err != nil || len(l) != tc.want {
				t.Errorf("%s: got %d want %d (%v)", name, len(l), tc.want, err)
			}
		}
		cc, err := js.CountByErrorClass(ctx, "A", t0.Add(-time.Hour))
		if err != nil || len(cc) != 2 || cc[0] != (ClassCount{"too_large", 2}) || cc[1] != (ClassCount{"scan_timeout", 1}) {
			t.Fatalf("class counts: %+v %v", cc, err)
		}
	})
}

func TestPruneOlderThan(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		cs, js, c := jobEnv(t, e)
		cB, _ := cs.Create(ctx, "B", validConn("cb"), t0)
		now := t0.Add(200 * 24 * time.Hour)
		old := now.Add(-JobRetention - time.Hour)
		fresh := now.Add(-time.Hour)
		oldDone, _ := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID, Repo: "a/old"}, old)
		_ = js.Finish(ctx, "A", oldDone.ID, FinishInput{Status: JobUnchanged}, old)
		oldB, _ := js.Enqueue(ctx, "B", JobInput{ConnectionID: cB.ID, Repo: "b/old"}, old)
		_ = js.Finish(ctx, "B", oldB.ID, FinishInput{Status: JobUnchanged}, old)
		stuck, _ := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID, Repo: "a/stuck"}, old) // still queued
		freshDone, _ := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID, Repo: "a/fresh"}, fresh)
		_ = js.Finish(ctx, "A", freshDone.ID, FinishInput{Status: JobUnchanged}, fresh)

		n, err := js.PruneOlderThan(ctx, now.Add(-JobRetention))
		if err != nil || n != 2 {
			t.Fatalf("pruned %d, %v", n, err)
		}
		left, _ := js.List(ctx, "A", JobFilter{})
		if len(left) != 2 {
			t.Fatalf("left: %+v", left)
		}
		if _, err := js.Get(ctx, "A", stuck.ID); err != nil {
			t.Fatalf("an unfinished job must survive pruning: %v", err)
		}
	})
}

func TestEnqueueValidation(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		_, js, c := jobEnv(t, e)
		if _, err := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID}, t0); !errors.Is(err, ErrInvalidJob) {
			t.Fatalf("no repo: %v", err)
		}
		if _, err := js.Enqueue(ctx, "A", JobInput{ConnectionID: "ghost", Repo: "a/b"}, t0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("ghost connection: %v", err)
		}
	})
}

func TestSchedulingSchemasAreIdempotent(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		if err := NewConnectionStore(e.db, e.postgres).EnsureSchema(ctx); err != nil {
			t.Fatal(err)
		}
		if err := NewJobStore(e.db, e.postgres).EnsureSchema(ctx); err != nil {
			t.Fatal(err)
		}
	})
}

func TestFailStaleRunning(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		_, js, c := jobEnv(t, e)
		running, _ := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID, Repo: "acme/a"}, t0)
		queued, _ := js.Enqueue(ctx, "A", JobInput{ConnectionID: c.ID, Repo: "acme/b"}, t0.Add(time.Second))
		if err := js.MarkRunning(ctx, "A", running.ID, t0); err != nil {
			t.Fatal(err)
		}
		n, err := js.FailStaleRunning(ctx, t0.Add(time.Hour))
		if err != nil || n != 1 {
			t.Fatalf("failed %d: %v", n, err)
		}
		g, _ := js.Get(ctx, "A", running.ID)
		if g.Status != JobFailed || g.ErrorClass != ClassInterrupted || g.FinishedAt == "" {
			t.Fatalf("running job: %+v", g)
		}
		if q, _ := js.Get(ctx, "A", queued.ID); q.Status != JobQueued {
			t.Fatalf("queued job touched: %+v", q)
		}
		if n, _ := js.FailStaleRunning(ctx, t0); n != 0 {
			t.Fatalf("second call failed %d", n)
		}
	})
}
