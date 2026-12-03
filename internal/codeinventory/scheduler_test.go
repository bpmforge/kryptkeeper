// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codeinventory

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"kryptkeeper/internal/codefetch"
	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/gitprovider"
)

const testToken = "tok-SECRET-0123456789"

type fakeClient struct {
	mu       sync.Mutex
	repos    map[string][]gitprovider.Repo
	listErr  map[string]error
	heads    map[string]string
	headErr  error
	archive  func(repo, sha string) (io.ReadCloser, error)
	lists    int
	archives int
	headCall int
}

func (f *fakeClient) ListRepos(_ context.Context, owner string, _ int) ([]gitprovider.Repo, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lists++
	if err := f.listErr[owner]; err != nil {
		return nil, err
	}
	return append([]gitprovider.Repo(nil), f.repos[owner]...), nil
}

func (f *fakeClient) HeadCommit(_ context.Context, repo, _ string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.headCall++
	if f.headErr != nil {
		return "", f.headErr
	}
	return f.heads[repo], nil
}

func (f *fakeClient) Archive(_ context.Context, repo, sha string) (io.ReadCloser, error) {
	f.mu.Lock()
	f.archives++
	fn := f.archive
	f.mu.Unlock()
	if fn != nil {
		return fn(repo, sha)
	}
	return io.NopCloser(bytes.NewReader(makeArchive("", 0))), nil
}

func (f *fakeClient) TokenInfo(context.Context) (gitprovider.TokenInfo, error) {
	return gitprovider.TokenInfo{}, nil
}

func (f *fakeClient) setHead(repo, sha string) {
	f.mu.Lock()
	f.heads[repo] = sha
	f.mu.Unlock()
}

func (f *fakeClient) setRepos(owner string, r ...gitprovider.Repo) {
	f.mu.Lock()
	f.repos[owner] = r
	f.mu.Unlock()
}

func makeArchive(gitmodules string, extra int) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	add := func(name, body string) {
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(body))
	}
	add("repo-abc/README", "hello")
	if gitmodules != "" {
		add("repo-abc/.gitmodules", gitmodules)
	}
	for i := range extra {
		add(fmt.Sprintf("repo-abc/f%d", i), "x")
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

type fakeRunner struct {
	mu       sync.Mutex
	result   func(jobID string) (*codescan.Result, codefetch.Stats, error)
	hold     time.Duration
	cur, max int
	scans    int
	sweeps   int
}

func (r *fakeRunner) Scan(_ context.Context, jobID string, archive io.Reader, _ codefetch.Limits) (*codescan.Result, codefetch.Stats, error) {
	r.mu.Lock()
	r.cur++
	r.max = max(r.max, r.cur)
	r.scans++
	fn := r.result
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		r.cur--
		r.mu.Unlock()
	}()
	if _, err := io.Copy(io.Discard, archive); err != nil {
		return nil, codefetch.Stats{}, &codefetch.RunError{Class: codefetch.ClassUnpack, Err: fmt.Errorf("codefetch: tar: %w", err)}
	}
	time.Sleep(r.hold)
	if fn == nil {
		return okResult("fp1"), codefetch.Stats{Files: 3, Bytes: 100}, nil
	}
	return fn(jobID)
}

func (r *fakeRunner) Sweep() error {
	r.mu.Lock()
	r.sweeps++
	r.mu.Unlock()
	return nil
}

func okResult(fps ...string) *codescan.Result {
	res := &codescan.Result{SchemaVersion: codescan.SchemaVersion, ScannerVersion: "1.7.0", RulesetVersion: "r1", Profile: "nist-2030"}
	for _, fp := range fps {
		res.Findings = append(res.Findings, codescan.Finding{
			Fingerprint: fp, Code: cryptoinventory.CodeBrokenHash, RuleID: "KK0001", Severity: "high", Confidence: "high",
			Path: "src/" + fp + ".go", Line: 3, Language: "go", Algorithm: "MD5", BaselineState: codescan.BaselineNew,
		})
	}
	return res
}

func ghRepo(owner, name string) gitprovider.Repo {
	return gitprovider.Repo{FullName: owner + "/" + name, WebURL: "https://github.com/" + owner + "/" + name, DefaultBranch: "main"}
}

type harness struct {
	t      *testing.T
	e      *env
	s      *Scheduler
	client *fakeClient
	run    *fakeRunner
	conns  *ConnectionStore
	jobs   *JobStore
	logs   *bytes.Buffer
	now    time.Time
	tenant string
	conn   Connection
	set    Settings
	ing    Ingester
	token  func() (string, error)
}

func newHarness(t *testing.T, e *env, tenant string, in ConnectionInput, set Settings) *harness {
	t.Helper()
	h := &harness{t: t, e: e, tenant: tenant, logs: &bytes.Buffer{}, now: t0, set: set}
	h.client = &fakeClient{repos: map[string][]gitprovider.Repo{}, listErr: map[string]error{}, heads: map[string]string{}}
	h.run = &fakeRunner{}
	h.conns = NewConnectionStore(e.db, e.postgres)
	h.jobs = NewJobStore(e.db, e.postgres)
	h.ing = e.store
	h.token = func() (string, error) { return testToken, nil }
	c, err := h.conns.Create(context.Background(), tenant, in, t0)
	if err != nil {
		t.Fatal(err)
	}
	h.conn = c
	h.build()
	return h
}

func (h *harness) build() {
	s, err := NewScheduler(SchedulerDeps{
		Connections: h.conns, Jobs: h.jobs,
		Providers: func(Connection, string) (gitprovider.Client, error) { return h.client, nil },
		Tokens:    func(context.Context, Connection) (string, error) { return h.token() },
		Runner:    h.run, Ingest: h.ing, Settings: h.set,
		Log:   slog.New(slog.NewTextHandler(h.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Now:   func() time.Time { return h.now },
		Sleep: func(context.Context, time.Duration) error { return nil },
	})
	if err != nil {
		h.t.Fatal(err)
	}
	h.s = s
}

func (h *harness) listJobs(status string) []Job {
	h.t.Helper()
	js, err := h.jobs.List(context.Background(), h.tenant, JobFilter{ConnectionID: h.conn.ID, Status: status})
	if err != nil {
		h.t.Fatal(err)
	}
	return js
}

func (h *harness) link(repo string) RepoLink {
	h.t.Helper()
	ls, err := h.conns.ListRepos(context.Background(), h.tenant, h.conn.ID)
	if err != nil {
		h.t.Fatal(err)
	}
	for _, l := range ls {
		if l.RepoFullName == repo {
			return l
		}
	}
	h.t.Fatalf("no link for %s", repo)
	return RepoLink{}
}

func (h *harness) activeAssets() int {
	h.t.Helper()
	return len(h.e.assets(h.t, stampTenant(h.tenant), false))
}

func on(version string) Settings {
	return Settings{Enabled: true, ScannerVersion: "1.7.0", RulesetVersion: version}
}

func connIn(owners ...string) ConnectionInput {
	in := validConn("main")
	in.Owners = owners
	return in
}

func TestDisabledSchedulerDoesNothing(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), Settings{})
		h.client.setRepos("acme", ghRepo("acme", "a"))
		ctx := context.Background()
		if n, err := h.s.Tick(ctx); n != 0 || err != nil {
			t.Fatalf("tick: %d %v", n, err)
		}
		if _, err := h.s.EnqueueNow(ctx, "acme", h.conn.ID, ""); !errors.Is(err, ErrSchedulerDisabled) {
			t.Fatalf("scan now: %v", err)
		}
		if err := h.s.Run(ctx); err != nil {
			t.Fatal(err)
		}
		h.s.Drain(ctx)
		if h.client.lists != 0 || h.run.sweeps != 0 || h.run.scans != 0 || len(h.listJobs("")) != 0 {
			t.Fatalf("disabled scheduler acted: lists=%d sweeps=%d scans=%d", h.client.lists, h.run.sweeps, h.run.scans)
		}
		if got, _ := h.conns.Get(ctx, "acme", h.conn.ID); got.LastListingAt != "" {
			t.Fatal("listing recorded while disabled")
		}
	})
}

func TestTickFiltersJitterAndSchedule(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		in := connIn("acme")
		in.Include, in.Exclude = []string{"svc-*"}, []string{"*-skip"}
		set := on("r1")
		set.Jitter = time.Hour
		h := newHarness(t, e, "acme", in, set)
		arch, fork, empty := ghRepo("acme", "svc-arch"), ghRepo("acme", "svc-fork"), ghRepo("acme", "svc-empty")
		arch.Archived, fork.Fork, empty.Empty, empty.DefaultBranch = true, true, true, ""
		h.client.setRepos("acme", ghRepo("acme", "svc-a"), ghRepo("acme", "svc-b"), ghRepo("acme", "svc-skip"),
			ghRepo("acme", "tools"), arch, fork, empty)
		ctx := context.Background()

		n, err := h.s.Tick(ctx)
		if err != nil || n != 2 {
			t.Fatalf("tick queued %d: %v", n, err)
		}
		for _, j := range h.listJobs(JobQueued) {
			at, _ := time.Parse(scanTimeFormat, j.QueuedAt)
			if at.Before(t0) || !at.Before(t0.Add(time.Hour)) {
				t.Fatalf("job %s queued at %s outside the jitter window", j.Repo, j.QueuedAt)
			}
		}
		got, _ := h.conns.Get(ctx, "acme", h.conn.ID)
		if got.LastListingStatus != ListingOK || got.LastListingAt == "" {
			t.Fatalf("listing not recorded: %+v", got)
		}
		if n, _ := h.s.Tick(ctx); n != 0 {
			t.Fatalf("same slot ticked twice: %d", n)
		}
		h.now = t0.Add(24 * time.Hour)
		if n, _ := h.s.Tick(ctx); n != 0 { // the first two jobs are still queued
			t.Fatalf("queued repositories were queued again: %d", n)
		}
	})
}

func TestDueSchedule(t *testing.T) {
	hour := 2
	c := Connection{ConnectionInput: ConnectionInput{Enabled: true, Schedule: ScheduleDaily, ScheduleHour: &hour}}
	day := func(d, h int) time.Time { return time.Date(2026, 12, d, h, 0, 0, 0, time.UTC) }
	stamp := func(tm time.Time) string { return tm.Format(scanTimeFormat) }
	cases := []struct {
		name   string
		mod    func(*Connection)
		now    time.Time
		due    bool
		weekly bool
	}{
		{"never listed", func(c *Connection) {}, day(3, 12), true, false},
		{"listed after today's slot", func(c *Connection) { c.LastListingAt = stamp(day(3, 2)) }, day(3, 12), false, false},
		{"listed yesterday, slot passed", func(c *Connection) { c.LastListingAt = stamp(day(2, 2)) }, day(3, 3), true, false},
		{"before today's slot", func(c *Connection) { c.LastListingAt = stamp(day(2, 3)) }, day(3, 1), false, false},
		{"off", func(c *Connection) { c.Schedule = ScheduleOff }, day(3, 12), false, false},
		{"disabled", func(c *Connection) { c.Enabled = false }, day(3, 12), false, false},
		{"weekly too soon", func(c *Connection) { c.Schedule = ScheduleWeekly; c.LastListingAt = stamp(day(1, 2)) }, day(5, 12), false, true},
		{"weekly a week on", func(c *Connection) { c.Schedule = ScheduleWeekly; c.LastListingAt = stamp(day(1, 2)) }, day(8, 3), true, true},
	}
	for _, tc := range cases {
		cc := c
		tc.mod(&cc)
		if got := cc.due(tc.now); got != tc.due {
			t.Errorf("%s: due = %v, want %v", tc.name, got, tc.due)
		}
	}
}

func TestUnchangedSkipsDownload(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		h.client.setRepos("acme", ghRepo("acme", "svc"))
		h.client.setHead("acme/svc", "aaaaaaa1")
		ctx := context.Background()
		runOnce := func() Job {
			t.Helper()
			h.now = h.now.Add(time.Minute) // job ids and order follow the clock
			if _, err := h.s.EnqueueNow(ctx, "acme", h.conn.ID, "acme/svc"); err != nil {
				t.Fatal(err)
			}
			h.s.Drain(ctx)
			return h.listJobs("")[0]
		}
		if _, err := h.s.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		h.s.Drain(ctx)
		if j := h.listJobs("")[0]; j.Status != JobOK || j.Commit != "aaaaaaa1" || j.Findings != 1 || j.SourceID == "" {
			t.Fatalf("first run: %+v", j)
		}
		if j := runOnce(); j.Status != JobUnchanged || j.Commit != "aaaaaaa1" {
			t.Fatalf("same commit: %+v", j)
		}
		if h.client.archives != 1 || h.run.scans != 1 {
			t.Fatalf("an unchanged repository was downloaded: archives=%d scans=%d", h.client.archives, h.run.scans)
		}
		h.client.setHead("acme/svc", "bbbbbbb2")
		if j := runOnce(); j.Status != JobOK || h.client.archives != 2 {
			t.Fatalf("new commit: %+v archives=%d", j, h.client.archives)
		}
		h.set.RulesetVersion = "r2"
		h.run.result = func(string) (*codescan.Result, codefetch.Stats, error) {
			r := okResult("fp1")
			r.RulesetVersion = "r2"
			return r, codefetch.Stats{Files: 1}, nil
		}
		h.build()
		if j := runOnce(); j.Status != JobOK || h.client.archives != 3 {
			t.Fatalf("new rule set: %+v archives=%d", j, h.client.archives)
		}
		if j := runOnce(); j.Status != JobUnchanged || h.client.archives != 3 {
			t.Fatalf("rule set recorded: %+v", j)
		}
		// Unset versions never skip: the scheduler cannot prove sameness.
		h.set.ScannerVersion = ""
		h.build()
		if j := runOnce(); j.Status != JobOK {
			t.Fatalf("no versions configured: %+v", j)
		}
	})
}

func TestFailureClasses(t *testing.T) {
	cases := []struct {
		name  string
		setup func(h *harness)
		class string
	}{
		{"too_large from the stream", func(h *harness) {
			h.client.archive = func(string, string) (io.ReadCloser, error) {
				return io.NopCloser(io.MultiReader(bytes.NewReader([]byte("x")), errReader{gitprovider.ErrTooLarge})), nil
			}
		}, ClassTooLarge},
		{"too_large from the unpacker", func(h *harness) {
			h.run.result = func(string) (*codescan.Result, codefetch.Stats, error) {
				return nil, codefetch.Stats{}, &codefetch.RunError{Class: codefetch.ClassTooLarge, Err: codefetch.ErrTooLarge}
			}
		}, ClassTooLarge},
		{"scan_timeout", func(h *harness) {
			h.run.result = func(string) (*codescan.Result, codefetch.Stats, error) {
				return nil, codefetch.Stats{Files: 4}, &codefetch.RunError{Class: codefetch.ClassTimeout, Err: context.DeadlineExceeded}
			}
		}, ClassScanTimeout},
		{"scan_failed", func(h *harness) {
			h.run.result = func(string) (*codescan.Result, codefetch.Stats, error) {
				return nil, codefetch.Stats{}, &codefetch.RunError{Class: codefetch.ClassScanFailed, Err: errors.New("exit 2")}
			}
		}, codefetch.ClassScanFailed},
		{"access denied at head", func(h *harness) {
			h.client.headErr = &cryptoinventory.ClassedError{Class: cryptoinventory.ClassAccessDenied, Err: gitprovider.ErrForbidden}
		}, cryptoinventory.ClassAccessDenied},
		{"credential unavailable", func(h *harness) {
			// The listing used the working token; the job's resolution fails.
			h.token = func() (string, error) { return "", errors.New("vault sealed") }
		}, cryptoinventory.ClassCredential},
	}
	forEachEngine(t, func(t *testing.T, e *env) {
		for i, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				h := newHarness(t, e, fmt.Sprintf("tenant%d", i), connIn("acme"), on("r1"))
				h.client.setRepos("acme", ghRepo("acme", "svc"))
				h.client.setHead("acme/svc", "aaaaaaa1")
				ctx := context.Background()
				if _, err := h.s.Tick(ctx); err != nil {
					t.Fatal(err)
				}
				tc.setup(h)
				h.s.Drain(ctx)
				js := h.listJobs("")
				if len(js) != 1 || js[0].Status != JobFailed || js[0].ErrorClass != tc.class {
					t.Fatalf("job: %+v", js)
				}
				if h.link("acme/svc").LastScheduledCommit != "" {
					t.Fatal("a failed scan was recorded as the last successful one")
				}
			})
		}
	})
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

func TestPartialAndFailedScansRetireNothing(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		h.client.setRepos("acme", ghRepo("acme", "svc"))
		ctx := context.Background()
		scanWith := func(head string, res func(string) (*codescan.Result, codefetch.Stats, error)) Job {
			t.Helper()
			h.now = h.now.Add(time.Minute)
			h.client.setHead("acme/svc", head)
			h.run.result = res
			if _, err := h.s.EnqueueNow(ctx, "acme", h.conn.ID, ""); err != nil {
				t.Fatal(err)
			}
			h.s.Drain(ctx)
			return h.listJobs("")[0]
		}
		two := func(string) (*codescan.Result, codefetch.Stats, error) {
			return okResult("fp1", "fp2"), codefetch.Stats{Files: 2}, nil
		}
		if j := scanWith("aaaaaaa1", two); j.Status != JobOK || h.activeAssets() != 2 {
			t.Fatalf("first: %+v assets=%d", j, h.activeAssets())
		}
		partial := func(string) (*codescan.Result, codefetch.Stats, error) {
			r := okResult("fp1")
			r.Summary.Partial = true
			return r, codefetch.Stats{Files: 1}, nil
		}
		if j := scanWith("bbbbbbb2", partial); j.Status != JobPartial || h.activeAssets() != 2 {
			t.Fatalf("scanner-partial: %+v assets=%d", j, h.activeAssets())
		}
		if h.link("acme/svc").LastScheduledCommit != "aaaaaaa1" {
			t.Fatal("a partial scan replaced the last successful commit")
		}
		largeSkip := func(string) (*codescan.Result, codefetch.Stats, error) {
			return okResult("fp1"), codefetch.Stats{Files: 1, SkippedLarge: 1}, nil
		}
		if j := scanWith("ccccccc3", largeSkip); j.Status != JobPartial || j.SkippedLarge != 1 || h.activeAssets() != 2 {
			t.Fatalf("unpack-partial: %+v assets=%d", j, h.activeAssets())
		}
		boom := func(string) (*codescan.Result, codefetch.Stats, error) {
			return nil, codefetch.Stats{}, &codefetch.RunError{Class: codefetch.ClassScanFailed, Err: errors.New("exit 2")}
		}
		if j := scanWith("ddddddd4", boom); j.Status != JobFailed || h.activeAssets() != 2 {
			t.Fatalf("failed: %+v assets=%d", j, h.activeAssets())
		}
		one := func(string) (*codescan.Result, codefetch.Stats, error) {
			return okResult("fp1"), codefetch.Stats{Files: 1}, nil
		}
		if j := scanWith("eeeeeee5", one); j.Status != JobOK || h.activeAssets() != 1 {
			t.Fatalf("complete scan must retire fp2: %+v assets=%d", j, h.activeAssets())
		}
	})
}

func TestScheduledScanSharesUploadRepositoryRow(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		h.client.setRepos("acme", ghRepo("acme", "svc"))
		h.client.setHead("acme/svc", "aaaaaaa1")
		ctx := context.Background()
		up := scan("github.com/acme/svc", finding("up1", cryptoinventory.CodeBrokenHash))
		up.Tenant = "acme"
		rec := e.ingest(t, up)
		if _, err := h.s.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		h.s.Drain(ctx)
		j := h.listJobs("")[0]
		if j.Status != JobOK || j.SourceID != rec.SourceID {
			t.Fatalf("scheduled scan used another source: job=%+v upload=%s", j, rec.SourceID)
		}
		var n int
		if err := e.db.QueryRow(`SELECT COUNT(*) FROM crypto_sources WHERE provider = 'repository'`).Scan(&n); err != nil || n != 1 {
			t.Fatalf("repository sources: %d %v", n, err)
		}
		// The newest default-branch scan owns the inventory: the scheduled
		// scan reports fp1 only, so the upload's finding is retired.
		if a := e.assets(t, "acme", false); len(a) != 1 {
			t.Fatalf("assets after scheduled scan: %d", len(a))
		}
		scans, _ := e.store.Scans(ctx, cryptoinventory.Scope{Tenant: "acme"}, rec.SourceID, 10)
		// Both scans can carry the same timestamp, so order is not asserted.
		found := false
		for _, sc := range scans {
			if sc.Ref == "refs/heads/main" && sc.DefaultBranch && sc.Commit == "aaaaaaa1" {
				found = true
			}
		}
		if len(scans) != 2 || !found {
			t.Fatalf("scan records: %+v", scans)
		}
	})
}

func TestNotVisibleAfterThreeCompleteListings(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		h.client.setRepos("acme", ghRepo("acme", "svc"), ghRepo("acme", "other"))
		h.client.setHead("acme/svc", "aaaaaaa1")
		h.client.setHead("acme/other", "aaaaaaa2")
		ctx := context.Background()
		if _, err := h.s.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		h.s.Drain(ctx)
		assets := h.activeAssets()
		if assets == 0 {
			t.Fatal("no findings ingested")
		}
		h.client.setRepos("acme", ghRepo("acme", "other"))
		next := func() {
			h.now = h.now.Add(24 * time.Hour)
			if _, err := h.s.Tick(ctx); err != nil {
				t.Fatal(err)
			}
			h.s.Drain(ctx)
		}
		next()
		next()
		if l := h.link("acme/svc"); l.ConsecutiveMisses != 2 || l.NotVisible {
			t.Fatalf("after two misses: %+v", l)
		}
		// A listing that failed is no evidence of absence.
		h.client.listErr["acme"] = &cryptoinventory.ClassedError{Class: cryptoinventory.ClassUnreachable, Err: gitprovider.ErrUpstream}
		next()
		if l := h.link("acme/svc"); l.ConsecutiveMisses != 2 {
			t.Fatalf("failed listing counted as a miss: %+v", l)
		}
		if got, _ := h.conns.Get(ctx, "acme", h.conn.ID); got.LastListingStatus != ListingFailed || got.LastListingErrorClass != cryptoinventory.ClassUnreachable {
			t.Fatalf("failed listing not recorded: %+v", got)
		}
		delete(h.client.listErr, "acme")
		next()
		if l := h.link("acme/svc"); !l.NotVisible {
			t.Fatalf("third miss: %+v", l)
		}
		if h.activeAssets() != assets {
			t.Fatal("findings were retired when the repository vanished")
		}
		if len(h.listJobs(JobQueued)) != 0 {
			t.Fatal("a not_visible repository was queued")
		}
	})
}

func TestConcurrencyCap(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		e.db.SetMaxOpenConns(1) // SQLite allows one writer; the cap under test is the scheduler's
		for i, tc := range []struct{ asked, want int }{{0, 1}, {2, 2}, {9, 4}} {
			set := on("r1")
			set.Concurrency = tc.asked
			h := newHarness(t, e, fmt.Sprintf("cap%d", i), connIn("acme"), set)
			h.ing = fakeIngester{}
			h.build()
			var repos []gitprovider.Repo
			for j := range 8 {
				name := fmt.Sprintf("svc%d", j)
				repos = append(repos, ghRepo("acme", name))
				h.client.setHead("acme/"+name, fmt.Sprintf("a%06d", j))
			}
			h.client.setRepos("acme", repos...)
			h.run.hold = 30 * time.Millisecond
			ctx := context.Background()
			if n, err := h.s.Tick(ctx); err != nil || n != 8 {
				t.Fatalf("tick: %d %v", n, err)
			}
			h.s.Drain(ctx)
			if h.run.max > tc.want || h.run.max < 1 {
				t.Fatalf("asked %d: peak concurrent scans %d, want at most %d", tc.asked, h.run.max, tc.want)
			}
			if tc.want > 1 && h.run.max < 2 {
				t.Fatalf("asked %d: no parallelism, peak %d", tc.asked, h.run.max)
			}
			if len(h.listJobs(JobOK)) != 8 {
				t.Fatalf("finished jobs: %d", len(h.listJobs(JobOK)))
			}
		}
	})
}

type fakeIngester struct{}

func (fakeIngester) Ingest(_ context.Context, in ScanInput) (ScanRecord, error) {
	return ScanRecord{SourceID: "src-" + in.Repository, Outcome: OutcomeApplied}, nil
}

func TestTenantIsolation(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		ctx := context.Background()
		a := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		a.client.setRepos("acme", ghRepo("acme", "svc"))
		a.client.setHead("acme/svc", "aaaaaaa1")
		// A second tenant's connection on the same stores, same repository name.
		b := newHarness(t, e, "globex", connIn("acme"), on("r1"))
		b.client = a.client
		b.build()
		if _, err := a.s.EnqueueNow(ctx, "globex", a.conn.ID, ""); !errors.Is(err, ErrNotFound) {
			t.Fatalf("tenant globex scanning acme's connection: %v", err)
		}
		if n, err := a.s.Tick(ctx); err != nil || n != 2 { // the tick is hub-wide
			t.Fatalf("tick: %d %v", n, err)
		}
		a.s.Drain(ctx)
		for _, h := range []*harness{a, b} {
			js := h.listJobs("")
			if len(js) != 1 || js[0].Tenant != stampTenant(h.tenant) || js[0].Status != JobOK {
				t.Fatalf("%s jobs: %+v", h.tenant, js)
			}
		}
		if len(e.assets(t, "acme", false)) != 1 || len(e.assets(t, "globex", false)) != 1 {
			t.Fatal("findings did not land in each tenant's own inventory")
		}
		var n int
		if err := e.db.QueryRow(`SELECT COUNT(*) FROM crypto_sources WHERE provider = 'repository'`).Scan(&n); err != nil || n != 2 {
			t.Fatalf("each tenant needs its own repository source: %d %v", n, err)
		}
	})
}

func TestTokenNeverStored(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		h.client.setRepos("acme", ghRepo("acme", "svc"))
		h.client.setHead("acme/svc", "aaaaaaa1")
		h.client.headErr = errors.New("GET https://api.example/repos?access_token=" + testToken + " failed")
		ctx := context.Background()
		if _, err := h.s.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		h.s.Drain(ctx)
		// A listing failure carrying the token is scrubbed too.
		h.client.listErr["acme"] = errors.New("Authorization: Bearer " + testToken)
		h.now = h.now.Add(24 * time.Hour)
		_, _ = h.s.Tick(ctx)
		if h.client.headCall == 0 {
			t.Fatal("the job never reached the provider")
		}
		js := h.listJobs("")
		// The repository job, plus the connection-level row of the failed listing.
		if len(js) != 2 || js[0].Status != JobFailed || js[1].Status != JobFailed {
			t.Fatalf("jobs: %+v", js)
		}
		conn, _ := h.conns.Get(ctx, "acme", h.conn.ID)
		for name, text := range map[string]string{"log": h.logs.String(), "jobs": fmt.Sprintf("%+v", js), "connection": fmt.Sprintf("%+v", conn)} {
			if strings.Contains(text, testToken) {
				t.Fatalf("token leaked into the %s", name)
			}
		}
		if !strings.Contains(h.logs.String(), "[redacted]") {
			t.Fatal("expected a scrubbed error in the log")
		}
	})
}

func TestListingFailureRecordsConnectionJob(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		h.client.listErr["acme"] = &cryptoinventory.ClassedError{Class: cryptoinventory.ClassAccessDenied,
			Err: errors.New("HTTP 401 Authorization: Bearer " + testToken)}
		ctx := context.Background()
		// Scheduled tick: one failed, repository-less row with the class.
		if n, err := h.s.Tick(ctx); err != nil || n != 0 {
			t.Fatalf("tick: %d %v", n, err)
		}
		js := h.listJobs(JobFailed)
		if len(js) != 1 || js[0].Repo != "" || js[0].ErrorClass != cryptoinventory.ClassAccessDenied || js[0].FinishedAt == "" {
			t.Fatalf("tick jobs: %+v", js)
		}
		// Scan now: the error carries the class and one more row is written.
		_, err := h.s.EnqueueNow(ctx, "acme", h.conn.ID, "")
		var le *ListingError
		if !errors.As(err, &le) || le.Class != cryptoinventory.ClassAccessDenied {
			t.Fatalf("scan now error: %v", err)
		}
		if js = h.listJobs(JobFailed); len(js) != 2 {
			t.Fatalf("after scan now: %+v", js)
		}
		counts, err := h.jobs.CountByErrorClass(ctx, "acme", t0.Add(-time.Hour))
		if err != nil || len(counts) != 1 || counts[0].ErrorClass != cryptoinventory.ClassAccessDenied || counts[0].Count != 2 {
			t.Fatalf("counts: %+v %v", counts, err)
		}
		// The worker never claims these rows.
		if h.s.runOne(ctx) {
			t.Fatal("a failed listing row was claimed")
		}
		if strings.Contains(fmt.Sprintf("%+v %+v", js, counts), testToken) {
			t.Fatal("token in job rows")
		}
	})
}

func TestSubmoduleAndLFSCounts(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		h.client.setRepos("acme", ghRepo("acme", "svc"))
		h.client.setHead("acme/svc", "aaaaaaa1")
		mods := "[submodule \"a\"]\n\tpath = a\n\turl = https://x/a\n[submodule \"b\"]\n\tpath = b\n"
		h.client.archive = func(string, string) (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(makeArchive(mods, 5))), nil
		}
		h.run.result = func(string) (*codescan.Result, codefetch.Stats, error) {
			return okResult("fp1"), codefetch.Stats{Files: 7, LFSPointers: 3}, nil
		}
		ctx := context.Background()
		_, _ = h.s.Tick(ctx)
		h.s.Drain(ctx)
		j := h.listJobs("")[0]
		if j.Status != JobOK || j.Submodules != 2 || j.LFSPointers != 3 || j.Files != 7 {
			t.Fatalf("counts: %+v", j)
		}
	})
}

func TestCountSubmodules(t *testing.T) {
	if n := countSubmodules(bytes.NewReader(makeArchive("", 3))); n != 0 {
		t.Fatalf("no .gitmodules: %d", n)
	}
	if n := countSubmodules(bytes.NewReader(makeArchive("[submodule \"x\"]\n", 0))); n != 1 {
		t.Fatalf("one: %d", n)
	}
	if n := countSubmodules(strings.NewReader("not gzip")); n != 0 {
		t.Fatalf("garbage: %d", n)
	}
}

func TestScanNowSingleRepositoryAndNoDuplicates(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		h.client.setRepos("acme", ghRepo("acme", "svc"), ghRepo("acme", "other"))
		ctx := context.Background()
		if _, err := h.s.EnqueueNow(ctx, "acme", h.conn.ID, "acme/svc"); !errors.Is(err, ErrNotFound) {
			t.Fatalf("repository never listed: %v", err)
		}
		jobs, err := h.s.EnqueueNow(ctx, "acme", h.conn.ID, "")
		if err != nil || len(jobs) != 2 {
			t.Fatalf("scan now: %v %v", jobs, err)
		}
		at, _ := time.Parse(scanTimeFormat, jobs[0].QueuedAt)
		if !at.Equal(t0) {
			t.Fatalf("scan now was jittered: %s", jobs[0].QueuedAt)
		}
		if again, _ := h.s.EnqueueNow(ctx, "acme", h.conn.ID, ""); len(again) != 0 {
			t.Fatalf("queued twice: %v", again)
		}
		if one, err := h.s.EnqueueNow(ctx, "acme", h.conn.ID, "acme/svc"); err != nil || len(one) != 0 {
			t.Fatalf("single repo already queued: %v %v", one, err)
		}
		h.s.Drain(ctx)
		one, err := h.s.EnqueueNow(ctx, "acme", h.conn.ID, "acme/svc")
		if err != nil || len(one) != 1 || one[0].Repo != "acme/svc" {
			t.Fatalf("single repo: %v %v", one, err)
		}
	})
}

func TestRunWorksQueueUntilCancelled(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		set := on("r1")
		set.TickInterval, set.PollInterval = 10*time.Millisecond, 10*time.Millisecond
		e.db.SetMaxOpenConns(1) // the polling test and the workers share one SQLite writer
		h := newHarness(t, e, "acme", connIn("acme"), set)
		h.ing = fakeIngester{}
		h.build()
		h.client.setRepos("acme", ghRepo("acme", "svc"))
		h.client.setHead("acme/svc", "aaaaaaa1")
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- h.s.Run(ctx) }()
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if len(h.listJobs(JobOK)) == 1 {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if len(h.listJobs(JobOK)) != 1 || h.run.sweeps != 1 {
			t.Fatalf("jobs ok=%d sweeps=%d", len(h.listJobs(JobOK)), h.run.sweeps)
		}
	})
}

func TestScheduledScanStampsSchedulerKeyID(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		h.client.setRepos("acme", ghRepo("acme", "svc"))
		h.client.setHead("acme/svc", "aaaaaaa1")
		ctx := context.Background()
		if _, err := h.s.Tick(ctx); err != nil {
			t.Fatal(err)
		}
		h.s.Drain(ctx)
		j := h.listJobs(JobOK)[0]
		scans, err := e.store.Scans(ctx, cryptoinventory.Scope{Tenant: "acme"}, j.SourceID, 10)
		if err != nil || len(scans) != 1 || scans[0].APIKeyID != ScheduledScanKeyID {
			t.Fatalf("scans=%+v err=%v", scans, err)
		}
	})
}

func TestLiveFlagStopsWork(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		h := newHarness(t, e, "acme", connIn("acme"), on("r1"))
		h.client.setRepos("acme", ghRepo("acme", "svc"))
		h.client.setHead("acme/svc", "aaaaaaa1")
		live := true
		h.s.Enabled = func(context.Context) bool { return live }
		ctx := context.Background()
		if n, err := h.s.Tick(ctx); err != nil || n != 1 {
			t.Fatalf("tick on: %d %v", n, err)
		}
		live = false
		h.s.Drain(ctx)
		if len(h.listJobs(JobQueued)) != 1 {
			t.Fatal("a queued job ran with the flag off")
		}
		if _, err := h.s.EnqueueNow(ctx, "acme", h.conn.ID, ""); !errors.Is(err, ErrSchedulerDisabled) {
			t.Fatalf("scan now with the flag off: %v", err)
		}
		if n, _ := h.s.Tick(ctx); n != 0 {
			t.Fatalf("tick with the flag off queued %d", n)
		}
		live = true
		h.s.Drain(ctx)
		if len(h.listJobs(JobOK)) != 1 {
			t.Fatal("job did not run once the flag was back on")
		}
	})
}

func TestRunFailsJobsLeftRunning(t *testing.T) {
	forEachEngine(t, func(t *testing.T, e *env) {
		set := on("r1")
		set.TickInterval, set.PollInterval = 10*time.Millisecond, 10*time.Millisecond
		h := newHarness(t, e, "acme", connIn("acme"), set)
		ctx := context.Background()
		j, err := h.jobs.Enqueue(ctx, "acme", JobInput{ConnectionID: h.conn.ID, Repo: "acme/gone"}, t0)
		if err != nil {
			t.Fatal(err)
		}
		if err := h.jobs.MarkRunning(ctx, "acme", j.ID, t0); err != nil {
			t.Fatal(err)
		}
		rctx, cancel := context.WithCancel(ctx)
		cancel() // Run does its start-up work and returns
		if err := h.s.Run(rctx); err != nil {
			t.Fatal(err)
		}
		got, _ := h.jobs.Get(ctx, "acme", j.ID)
		if got.Status != JobFailed || got.ErrorClass != ClassInterrupted {
			t.Fatalf("stale job: %+v", got)
		}
	})
}
