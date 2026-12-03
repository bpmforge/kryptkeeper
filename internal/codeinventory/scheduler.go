// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package codeinventory

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math/rand/v2"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"kryptkeeper/internal/codefetch"
	"kryptkeeper/internal/codescan"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/gitprovider"
)

// ErrSchedulerDisabled is returned by the entry points while
// code_scan.scheduled.enabled is off; the API maps it to not_supported.
var ErrSchedulerDisabled = errors.New("scheduled code scans are not enabled")

// Listing statuses stored on a connection.
const (
	ListingOK     = "ok"
	ListingCapped = "capped" // more repositories matched than max_repos; the first max_repos by name are scanned
	ListingFailed = "failed"
)

const (
	maxConcurrency = 4
	pruneEvery     = 24 * time.Hour
)

// ListingError is a failed listing of a connection. Class is the fixed word
// stored on the connection and on its failed job; Err is for the server log
// only (already scrubbed of the token) and must never reach a response.
type ListingError struct {
	Class string
	Err   error
}

func (e *ListingError) Error() string { return e.Class + ": " + e.Err.Error() }
func (e *ListingError) Unwrap() error { return e.Err }

// ProviderFactory builds the provider client for one job. It sets the
// connection's max_archive_mb and redirect allowlist on the client.
type ProviderFactory func(conn Connection, token string) (gitprovider.Client, error)

// TokenResolver resolves a connection's credential reference to a token for
// one job. The token lives in local variables only: it is never stored on a
// job row, logged or returned in an error.
type TokenResolver func(ctx context.Context, conn Connection) (string, error)

// ScanRunner is *codefetch.Runner.
type ScanRunner interface {
	Scan(ctx context.Context, jobID string, archive io.Reader, lim codefetch.Limits) (*codescan.Result, codefetch.Stats, error)
	Sweep() error
}

// Settings are the code_scan.scheduled.* options.
type Settings struct {
	Enabled      bool
	Concurrency  int           // 1..4, default 1
	Jitter       time.Duration // scheduled jobs start up to this long after the tick
	TickInterval time.Duration // default 1 minute
	PollInterval time.Duration // idle worker poll, default 5 seconds
	// ScannerVersion and RulesetVersion are the versions the child will run.
	// A repository is skipped as unchanged only when both are set and equal
	// the last successful scan's.
	ScannerVersion, RulesetVersion string
}

func (s Settings) concurrency() int {
	return min(max(s.Concurrency, 1), maxConcurrency)
}

// SchedulerDeps are the scheduler's collaborators.
type SchedulerDeps struct {
	Connections *ConnectionStore
	Jobs        *JobStore
	Providers   ProviderFactory
	Tokens      TokenResolver
	Runner      ScanRunner
	Ingest      Ingester
	Settings    Settings
	// Enabled is re-read on every tick, claim and "scan now", so turning the
	// flag off stops work without a restart. Nil means always on.
	Enabled func(ctx context.Context) bool
	Log     *slog.Logger
	Now     func() time.Time
	// Sleep waits for d or the context; tests replace it.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Scheduler lists connections, queues one job per matched repository and
// runs the queue (D-373).
type Scheduler struct {
	SchedulerDeps
	wake chan struct{}
	mu   sync.Mutex // guards lastPrune
	// lastPrune is when old jobs were last pruned.
	lastPrune time.Time
}

// NewScheduler checks the dependencies and applies defaults.
func NewScheduler(d SchedulerDeps) (*Scheduler, error) {
	if d.Connections == nil || d.Jobs == nil || d.Providers == nil || d.Tokens == nil || d.Runner == nil || d.Ingest == nil {
		return nil, errors.New("codeinventory: scheduler needs stores, provider factory, token resolver, runner and ingester")
	}
	if d.Log == nil {
		d.Log = slog.Default()
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	if d.Sleep == nil {
		d.Sleep = sleepContext
	}
	if d.Settings.TickInterval <= 0 {
		d.Settings.TickInterval = time.Minute
	}
	if d.Settings.PollInterval <= 0 {
		d.Settings.PollInterval = 5 * time.Second
	}
	return &Scheduler{SchedulerDeps: d, wake: make(chan struct{}, 1)}, nil
}

// on reports whether work may start: the start-up setting and the live flag.
func (s *Scheduler) on(ctx context.Context) bool {
	return s.Settings.Enabled && (s.Enabled == nil || s.Enabled(ctx))
}

func sleepContext(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Run sweeps leftover job directories, then ticks and works the queue until
// ctx ends. With the feature off it returns at once and touches nothing.
func (s *Scheduler) Run(ctx context.Context) error {
	if !s.Settings.Enabled {
		return nil
	}
	if err := s.Runner.Sweep(); err != nil {
		s.Log.Warn("code scan sweep failed", "error", err)
	}
	// Nothing of this hub's is running yet, so any job still "running" was
	// left by a crash.
	if n, err := s.Jobs.FailStaleRunning(context.WithoutCancel(ctx), s.Now()); err != nil {
		s.Log.Warn("code scan stale jobs not failed", "error", err)
	} else if n > 0 {
		s.Log.Warn("code scan jobs interrupted by a restart", "count", n)
	}
	var wg sync.WaitGroup
	for range s.Settings.concurrency() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.worker(ctx)
		}()
	}
	ticker := time.NewTicker(s.Settings.TickInterval)
	defer ticker.Stop()
	for {
		if n, err := s.Tick(ctx); err != nil {
			s.Log.Warn("code scan tick failed", "error", err)
		} else if n > 0 {
			s.Log.Info("code scan jobs queued", "count", n)
		}
		s.pruneIfDue(ctx)
		select {
		case <-ctx.Done():
			wg.Wait()
			return nil
		case <-ticker.C:
		}
	}
}

func (s *Scheduler) pruneIfDue(ctx context.Context) {
	now := s.Now()
	s.mu.Lock()
	due := now.Sub(s.lastPrune) >= pruneEvery
	if due {
		s.lastPrune = now
	}
	s.mu.Unlock()
	if !due {
		return
	}
	if n, err := s.Jobs.PruneOlderThan(ctx, now.Add(-JobRetention)); err != nil {
		s.Log.Warn("code scan job prune failed", "error", err)
	} else if n > 0 {
		s.Log.Info("code scan jobs pruned", "count", n)
	}
}

// Tick lists every due connection and queues its jobs, returning how many it
// queued. One connection's failure does not stop the others.
func (s *Scheduler) Tick(ctx context.Context) (int, error) {
	if !s.on(ctx) {
		return 0, nil
	}
	conns, err := s.Connections.ListDue(ctx)
	if err != nil {
		return 0, err
	}
	now := s.Now()
	total := 0
	for _, c := range conns {
		if !c.due(now) {
			continue
		}
		jobs, err := s.syncConnection(ctx, c, true)
		if err != nil {
			class := errorClassOf(err)
			var le *ListingError
			if errors.As(err, &le) {
				class = le.Class
			}
			s.Log.Warn("code connection listing failed", "connection", c.ID, "class", class)
			continue
		}
		total += len(jobs)
	}
	return total, nil
}

// due reports whether the connection's schedule slot has passed since its
// last listing. A connection never listed is due at once.
func (c Connection) due(now time.Time) bool {
	if !c.Enabled || c.Schedule == ScheduleOff {
		return false
	}
	hour := defaultScheduleHour
	if c.ScheduleHour != nil {
		hour = *c.ScheduleHour
	}
	now = now.UTC()
	slot := time.Date(now.Year(), now.Month(), now.Day(), hour, 0, 0, 0, time.UTC)
	if now.Before(slot) {
		slot = slot.AddDate(0, 0, -1)
	}
	last, err := time.Parse(scanTimeFormat, c.LastListingAt)
	if c.LastListingAt == "" || err != nil {
		return true
	}
	if c.Schedule == ScheduleWeekly {
		// Six days, not seven: a listing runs a little after its slot.
		return !last.After(slot.AddDate(0, 0, -6))
	}
	return last.Before(slot)
}

// EnqueueNow is "Scan now". An empty repo queues every repository of the
// connection (listing first), a named one queues just that repository. Jobs
// start at once, with no jitter.
func (s *Scheduler) EnqueueNow(ctx context.Context, tenant, connectionID, repo string) ([]Job, error) {
	if !s.on(ctx) {
		return nil, ErrSchedulerDisabled
	}
	conn, err := s.Connections.Get(ctx, tenant, connectionID)
	if err != nil {
		return nil, err
	}
	if repo == "" {
		jobs, err := s.syncConnection(ctx, conn, false)
		s.signal()
		return jobs, err
	}
	links, err := s.Connections.ListRepos(ctx, conn.Tenant, conn.ID)
	if err != nil {
		return nil, err
	}
	for _, l := range links {
		if l.RepoFullName != repo || l.NotVisible {
			continue
		}
		active, err := s.activeRepos(ctx, conn)
		if err != nil {
			return nil, err
		}
		if active[repo] {
			return nil, nil
		}
		j, err := s.Jobs.Enqueue(ctx, conn.Tenant, JobInput{ConnectionID: conn.ID, Repo: repo, SourceID: l.SourceID}, s.Now())
		if err != nil {
			return nil, err
		}
		s.signal()
		return []Job{j}, nil
	}
	return nil, ErrNotFound
}

func (s *Scheduler) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// activeRepos are the connection's repositories with a queued or running job,
// so a slow scan is not queued twice.
func (s *Scheduler) activeRepos(ctx context.Context, conn Connection) (map[string]bool, error) {
	out := map[string]bool{}
	for _, st := range []string{JobQueued, JobRunning} {
		jobs, err := s.Jobs.List(ctx, conn.Tenant, JobFilter{ConnectionID: conn.ID, Status: st, Limit: 500})
		if err != nil {
			return nil, err
		}
		for _, j := range jobs {
			out[j.Repo] = true
		}
	}
	return out, nil
}

// Matches applies a connection's include, exclude, archived and fork filters.
func (c Connection) Matches(r gitprovider.Repo) bool {
	if (r.Archived && !c.IncludeArchived) || (r.Fork && !c.IncludeForks) {
		return false
	}
	hit := func(patterns []string) bool {
		name := strings.ToLower(r.FullName)
		for _, p := range patterns {
			p = strings.ToLower(p)
			if ok, _ := path.Match(p, name); ok {
				return true
			}
			if ok, _ := path.Match(p, path.Base(name)); ok {
				return true
			}
		}
		return false
	}
	if len(c.Include) > 0 && !hit(c.Include) {
		return false
	}
	return !hit(c.Exclude)
}

// syncConnection lists the connection's owners, folds a complete listing into
// the repository links and queues a job per matched repository.
func (s *Scheduler) syncConnection(ctx context.Context, conn Connection, jittered bool) ([]Job, error) {
	now := s.Now()
	fail := func(err error) ([]Job, error) {
		class := errorClassOf(err)
		if rerr := s.Connections.RecordListing(ctx, conn.Tenant, conn.ID, ListingFailed, class, now); rerr != nil {
			s.Log.Warn("code connection listing not recorded", "connection", conn.ID, "error", rerr)
		}
		// A connection-level job row makes the failure visible to the jobs
		// API and the failures-by-class view, not just on the connection.
		if _, jerr := s.Jobs.RecordFailure(ctx, conn.Tenant, conn.ID, class, now); jerr != nil {
			s.Log.Warn("code connection listing failure job not recorded", "connection", conn.ID, "error", jerr)
		}
		return nil, &ListingError{Class: class, Err: err}
	}
	token, err := s.Tokens(ctx, conn)
	if err != nil {
		return fail(&cryptoinventory.ClassedError{Class: cryptoinventory.ClassCredential, Err: errors.New("credential could not be resolved")})
	}
	client, err := s.Providers(conn, token)
	if err != nil {
		return fail(&cryptoinventory.ClassedError{Class: cryptoinventory.ClassInvalidSource, Err: errors.New("provider client could not be built")})
	}
	limit := conn.MaxRepos
	if limit <= 0 {
		limit = defaultMaxRepos
	}
	byName := map[string]gitprovider.Repo{}
	for _, owner := range conn.Owners {
		// One more than the cap, so a listing over the cap is seen as such.
		repos, err := client.ListRepos(ctx, owner, limit+1)
		if err != nil {
			// Any owner failing makes the listing incomplete; it must not
			// count a miss against a repository that merely was not reached.
			return fail(scrub(err, token))
		}
		for _, r := range repos {
			if conn.Matches(r) {
				byName[r.FullName] = r
			}
		}
	}
	matched := make([]gitprovider.Repo, 0, len(byName))
	for _, r := range byName {
		matched = append(matched, r)
	}
	sort.Slice(matched, func(i, j int) bool { return matched[i].FullName < matched[j].FullName })
	status := ListingOK
	if len(matched) > limit {
		matched, status = matched[:limit], ListingCapped
	}
	listed := make([]ListedRepo, 0, len(matched))
	for _, r := range matched {
		listed = append(listed, ListedRepo{FullName: r.FullName, DefaultBranch: r.DefaultBranch})
	}
	if err := s.Connections.ApplyListing(ctx, conn.Tenant, conn.ID, listed); err != nil {
		return fail(err)
	}
	if err := s.Connections.RecordListing(ctx, conn.Tenant, conn.ID, status, "", now); err != nil {
		return nil, err
	}
	links, err := s.Connections.ListRepos(ctx, conn.Tenant, conn.ID)
	if err != nil {
		return nil, err
	}
	source := map[string]string{}
	for _, l := range links {
		source[l.RepoFullName] = l.SourceID
	}
	active, err := s.activeRepos(ctx, conn)
	if err != nil {
		return nil, err
	}
	var jobs []Job
	for _, r := range matched {
		if r.Empty || r.DefaultBranch == "" || active[r.FullName] {
			continue
		}
		at := now
		if jittered && s.Settings.Jitter > 0 {
			at = at.Add(time.Duration(rand.Int64N(int64(s.Settings.Jitter))))
		}
		j, err := s.Jobs.Enqueue(ctx, conn.Tenant, JobInput{ConnectionID: conn.ID, Repo: r.FullName, SourceID: source[r.FullName]}, at)
		if err != nil {
			return jobs, err
		}
		jobs = append(jobs, j)
	}
	return jobs, nil
}

// scrub removes the token from an error's text, keeping the class and the
// chain for errors.Is.
func scrub(err error, token string) error {
	if err == nil || token == "" || !strings.Contains(err.Error(), token) {
		return err
	}
	return &cryptoinventory.ClassedError{Class: errorClassOf(err), Err: errors.New(strings.ReplaceAll(err.Error(), token, "[redacted]"))}
}

// worker claims and runs jobs until ctx ends.
func (s *Scheduler) worker(ctx context.Context) {
	for ctx.Err() == nil {
		if s.runOne(ctx) {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-time.After(s.Settings.PollInterval):
		}
	}
}

// Drain runs queued jobs with the configured concurrency until the queue is
// empty and returns. Run does the same continuously; Drain serves tests and a
// one-shot "scan now" caller.
func (s *Scheduler) Drain(ctx context.Context) {
	if !s.Settings.Enabled {
		return
	}
	var wg sync.WaitGroup
	for range s.Settings.concurrency() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// A claim error (SQLite busy under parallel workers) is retried
			// briefly instead of ending the worker with jobs still queued.
			for misses := 0; ctx.Err() == nil && misses < 20; {
				claimed, empty := s.claimAndRun(ctx)
				switch {
				case claimed:
					misses = 0
				case empty:
					return
				default:
					misses++
					time.Sleep(10 * time.Millisecond)
				}
			}
		}()
	}
	wg.Wait()
}

// runOne claims one job and finishes it; false when none was run.
func (s *Scheduler) runOne(ctx context.Context) bool {
	claimed, _ := s.claimAndRun(ctx)
	return claimed
}

// claimAndRun reports whether a job ran and, when none did, whether that was
// because the queue is empty rather than because the claim failed.
func (s *Scheduler) claimAndRun(ctx context.Context) (claimed, empty bool) {
	if !s.on(ctx) {
		return false, true
	}
	job, err := s.Jobs.Claim(ctx, s.Now())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return false, true
		}
		if ctx.Err() == nil {
			s.Log.Warn("code scan claim failed", "error", err)
		}
		return false, false
	}
	s.process(ctx, job)
	return true, false
}
