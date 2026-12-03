// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codeinventory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

func validConn(name string) ConnectionInput {
	return ConnectionInput{Name: name, Provider: ProviderGitHub, CredentialRef: "cred:gh-readonly",
		Owners: []string{"acme"}, Enabled: true}
}

func TestConnectionCreateDefaultsAndRoundTrip(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		cs := NewConnectionStore(e.db, e.postgres)
		in := validConn("main")
		in.Include, in.Exclude = []string{"svc-*"}, []string{"*-archive"}
		c, err := cs.Create(ctx, "t1", in, t0)
		if err != nil {
			t.Fatal(err)
		}
		if c.MaxRepos != 500 || c.MaxArchiveMB != 500 || c.Schedule != ScheduleDaily || *c.ScheduleHour != 2 {
			t.Fatalf("defaults not applied: %+v", c)
		}
		if !slices.Equal(c.Owners, []string{"acme"}) || !slices.Equal(c.Include, []string{"svc-*"}) || !c.Enabled {
			t.Fatalf("round trip lost data: %+v", c)
		}
		if c.CreatedAt != "2026-12-01T12:00:00.000Z" || c.LastListingAt != "" {
			t.Fatalf("times: %+v", c)
		}
		if _, err := cs.Create(ctx, "t1", in, t0); !errors.Is(err, ErrDuplicateConnection) {
			t.Fatalf("duplicate name: %v", err)
		}
		if _, err := cs.Create(ctx, "t2", in, t0); err != nil {
			t.Fatalf("same name in another tenant must be allowed: %v", err)
		}
	})
}

func TestConnectionValidation(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		cs := NewConnectionStore(e.db, e.postgres)
		bad := map[string]func(*ConnectionInput){
			"no owners":     func(c *ConnectionInput) { c.Owners = nil },
			"bad provider":  func(c *ConnectionInput) { c.Provider = "bitbucket" },
			"bad schedule":  func(c *ConnectionInput) { c.Schedule = "hourly" },
			"bad hour":      func(c *ConnectionInput) { h := 24; c.ScheduleHour = &h },
			"no name":       func(c *ConnectionInput) { c.Name = " " },
			"control chars": func(c *ConnectionInput) { c.BaseURL = "https://x\n.example" },
			"negative cap":  func(c *ConnectionInput) { c.MaxRepos = -1 },
			"empty owner":   func(c *ConnectionInput) { c.Owners = []string{""} },
			"long ref":      func(c *ConnectionInput) { c.CredentialRef = strings.Repeat("a", 301) },
		}
		for name, mut := range bad {
			in := validConn("x")
			mut(&in)
			if _, err := cs.Create(context.Background(), "t1", in, t0); !errors.Is(err, ErrInvalidConnection) {
				t.Errorf("%s: want ErrInvalidConnection, got %v", name, err)
			}
		}
	})
}

func TestConnectionTenantIsolation(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		cs := NewConnectionStore(e.db, e.postgres)
		js := NewJobStore(e.db, e.postgres)
		a, err := cs.Create(ctx, "A", validConn("a-conn"), t0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Get(ctx, "B", a.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("B read A's connection: %v", err)
		}
		if _, err := cs.Update(ctx, "B", a.ID, validConn("hijack"), t0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("B updated A's connection: %v", err)
		}
		if err := cs.Delete(ctx, "B", a.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("B deleted A's connection: %v", err)
		}
		if err := cs.RecordListing(ctx, "B", a.ID, "ok", "", t0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("B wrote A's listing status: %v", err)
		}
		if err := cs.ApplyListing(ctx, "B", a.ID, []ListedRepo{{FullName: "acme/x"}}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("B listed repos into A's connection: %v", err)
		}
		if _, err := js.Enqueue(ctx, "B", JobInput{ConnectionID: a.ID, Repo: "acme/x"}, t0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("B queued a job on A's connection: %v", err)
		}
		if l, _ := cs.List(ctx, "B"); len(l) != 0 {
			t.Fatalf("B lists A's connections: %v", l)
		}
		got, err := cs.Get(ctx, "A", a.ID)
		if err != nil || got.Name != "a-conn" {
			t.Fatalf("A's row changed: %+v %v", got, err)
		}
		// the default tenant's two spellings are one tenant
		d, err := cs.Create(ctx, "default", validConn("d"), t0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Get(ctx, "", d.ID); err != nil {
			t.Fatalf("default tenant spellings differ: %v", err)
		}
	})
}

func TestConnectionUpdateListDelete(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		cs := NewConnectionStore(e.db, e.postgres)
		js := NewJobStore(e.db, e.postgres)
		c, _ := cs.Create(ctx, "t", validConn("one"), t0)
		other, _ := cs.Create(ctx, "t", validConn("two"), t0)
		in := validConn("one")
		in.Schedule, in.MaxRepos, in.IncludeForks = ScheduleWeekly, 50, true
		h := 5
		in.ScheduleHour = &h
		u, err := cs.Update(ctx, "t", c.ID, in, t0.Add(time.Hour))
		if err != nil || u.Schedule != ScheduleWeekly || u.MaxRepos != 50 || !u.IncludeForks || *u.ScheduleHour != 5 {
			t.Fatalf("update: %+v %v", u, err)
		}
		in.Name = "two"
		if _, err := cs.Update(ctx, "t", c.ID, in, t0); !errors.Is(err, ErrDuplicateConnection) {
			t.Fatalf("rename onto existing: %v", err)
		}
		if err := cs.RecordListing(ctx, "t", c.ID, "failed", "auth", t0); err != nil {
			t.Fatal(err)
		}
		g, _ := cs.Get(ctx, "t", c.ID)
		if g.LastListingStatus != "failed" || g.LastListingErrorClass != "auth" || g.LastListingAt == "" {
			t.Fatalf("listing status: %+v", g)
		}
		off := validConn("two")
		off.Schedule = ScheduleOff
		if _, err := cs.Update(ctx, "t", other.ID, off, t0); err != nil {
			t.Fatal(err)
		}
		due, err := cs.ListDue(ctx)
		if err != nil || len(due) != 1 || due[0].ID != c.ID {
			t.Fatalf("due: %+v %v", due, err)
		}
		l, _ := cs.List(ctx, "t")
		if len(l) != 2 || l[0].Name != "one" {
			t.Fatalf("list: %+v", l)
		}

		if err := cs.ApplyListing(ctx, "t", c.ID, []ListedRepo{{FullName: "acme/x", DefaultBranch: "main"}}); err != nil {
			t.Fatal(err)
		}
		if _, err := js.Enqueue(ctx, "t", JobInput{ConnectionID: c.ID, Repo: "acme/x"}, t0); err != nil {
			t.Fatal(err)
		}
		if _, err := js.Enqueue(ctx, "t", JobInput{ConnectionID: other.ID, Repo: "acme/y"}, t0); err != nil {
			t.Fatal(err)
		}
		if err := cs.Delete(ctx, "t", c.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := cs.Get(ctx, "t", c.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("deleted connection still there: %v", err)
		}
		if r, _ := cs.ListRepos(ctx, "t", c.ID); len(r) != 0 {
			t.Fatalf("repo links survived: %v", r)
		}
		jobs, _ := js.List(ctx, "t", JobFilter{})
		if len(jobs) != 1 || jobs[0].ConnectionID != other.ID {
			t.Fatalf("delete must remove only its own jobs: %+v", jobs)
		}
		if err := cs.Delete(ctx, "t", c.ID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("second delete: %v", err)
		}
	})
}

func TestApplyListingNotVisibleAfterThreeMisses(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		cs := NewConnectionStore(e.db, e.postgres)
		c, _ := cs.Create(ctx, "t", validConn("c"), t0)
		both := []ListedRepo{{FullName: "acme/a", DefaultBranch: "main"}, {FullName: "acme/b", DefaultBranch: "trunk"}}
		if err := cs.ApplyListing(ctx, "t", c.ID, both); err != nil {
			t.Fatal(err)
		}
		state := func() map[string]RepoLink {
			l, err := cs.ListRepos(ctx, "t", c.ID)
			if err != nil {
				t.Fatal(err)
			}
			m := map[string]RepoLink{}
			for _, r := range l {
				m[r.RepoFullName] = r
			}
			return m
		}
		if s := state(); s["acme/b"].DefaultBranch != "trunk" || s["acme/b"].NotVisible {
			t.Fatalf("initial: %+v", s)
		}
		onlyA := both[:1]
		for i := 1; i <= 3; i++ {
			if err := cs.ApplyListing(ctx, "t", c.ID, onlyA); err != nil {
				t.Fatal(err)
			}
			s := state()
			if s["acme/b"].ConsecutiveMisses != i || s["acme/b"].NotVisible != (i == 3) || s["acme/a"].NotVisible {
				t.Fatalf("after miss %d: %+v", i, s)
			}
		}
		if err := cs.ApplyListing(ctx, "t", c.ID, both); err != nil {
			t.Fatal(err)
		}
		if s := state(); s["acme/b"].NotVisible || s["acme/b"].ConsecutiveMisses != 0 {
			t.Fatalf("a returning repository must be visible again: %+v", s["acme/b"])
		}
	})
}

func TestRecordScheduledScan(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		cs := NewConnectionStore(e.db, e.postgres)
		c, _ := cs.Create(ctx, "t", validConn("c"), t0)
		if err := cs.RecordScheduledScan(ctx, "t", c.ID, "acme/a", "", "abc", "s1", "r1", t0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("unlisted repo: %v", err)
		}
		_ = cs.ApplyListing(ctx, "t", c.ID, []ListedRepo{{FullName: "acme/a", DefaultBranch: "main"}})
		if err := cs.RecordScheduledScan(ctx, "t", c.ID, "acme/a", "src1", "abc", "s1", "r1", t0); err != nil {
			t.Fatal(err)
		}
		// a later scan with no source keeps the link
		if err := cs.RecordScheduledScan(ctx, "t", c.ID, "acme/a", "", "def", "s1", "r2", t0); err != nil {
			t.Fatal(err)
		}
		l, _ := cs.ListRepos(ctx, "t", c.ID)
		if len(l) != 1 || l[0].SourceID != "src1" || l[0].LastScheduledCommit != "def" || l[0].LastRulesetVersion != "r2" || l[0].LastScheduledAt == "" {
			t.Fatalf("link: %+v", l)
		}
		if err := cs.RecordScheduledScan(ctx, "other", c.ID, "acme/a", "", "x", "s", "r", t0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("other tenant: %v", err)
		}
	})
}
