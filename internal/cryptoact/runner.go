// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"context"
	"errors"
	"sync"
	"time"
)

// Runner is the background driver of the run worker (W46-10). It polls the
// store for runs that still need a worker (approved, running, verifying,
// rolling_back), so an approved run executes and a run a crash left behind
// resumes, and hands each to Worker.Run under a bounded number of goroutines.
// All progress lives in the Store, so the runner keeps no run state.
type Runner struct {
	Store  *Store
	Worker *Worker
	// Interval between polls; default 5s.
	Interval time.Duration
	// MaxConcurrent bounds runs driven at once; default 4.
	MaxConcurrent int
	// Grace is how long Run lets in-flight runs finish after its context is
	// cancelled before their context is cancelled too; default 20s. A run
	// stopped that way stays where it is and resumes on the next start.
	Grace time.Duration
	// StartGrace is how long an approved run is left alone after it was
	// created: the approval handler creates a run and starts it in two
	// steps, and the runner must not start it in between. Default 15s.
	StartGrace time.Duration
	// Leader, when set, must return true for this replica to drive runs
	// (an HA lease); nil means always.
	Leader func(ctx context.Context) bool
	// Logf receives structured lines. Messages carry ids and short codes only.
	Logf func(format string, args ...any)

	mu       sync.Mutex
	inflight map[string]struct{}
	failures map[string]failure
	wg       sync.WaitGroup
	sem      chan struct{}
	workCtx  context.Context
	now      func() time.Time
}

type failure struct {
	n     int
	until time.Time
}

func (r *Runner) logf(format string, args ...any) {
	if r.Logf != nil {
		r.Logf(format, args...)
	}
}

func (r *Runner) clock() time.Time {
	if r.now != nil {
		return r.now()
	}
	return time.Now()
}

func (r *Runner) init(workCtx context.Context) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.inflight == nil {
		r.inflight = map[string]struct{}{}
		r.failures = map[string]failure{}
	}
	if r.sem == nil {
		n := r.MaxConcurrent
		if n <= 0 {
			n = 4
		}
		r.sem = make(chan struct{}, n)
	}
	r.workCtx = workCtx
}

// ErrorKind reduces an error to a fixed code safe for a log line.
func ErrorKind(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "interrupted"
	case errors.Is(err, ErrUnknownType):
		return "unknown_type"
	case errors.Is(err, ErrRunNotFound):
		return "not_found"
	case errors.Is(err, ErrPlanHashMismatch), errors.Is(err, ErrPlanStale):
		return "start_refused"
	}
	return "worker_error"
}

// Poll dispatches every eligible run that is not already being driven, up to
// the concurrency bound, and returns how many it started. It does not wait.
func (r *Runner) Poll(ctx context.Context) (int, error) {
	if r.Leader != nil && !r.Leader(ctx) {
		return 0, nil
	}
	if r.workCtx == nil {
		r.init(ctx)
	}
	refs, err := r.Store.ListActive(ctx, 0)
	if err != nil {
		return 0, err
	}
	startGrace := r.StartGrace
	if startGrace <= 0 {
		startGrace = 15 * time.Second
	}
	started := 0
	for _, ref := range refs {
		key := ref.Tenant + "/" + ref.ID
		r.mu.Lock()
		_, busy := r.inflight[key]
		f := r.failures[key]
		backoff := r.clock().Before(f.until)
		r.mu.Unlock()
		young := ref.State == StateApproved && r.clock().Sub(ref.CreatedAt) < startGrace
		if busy || backoff || young {
			continue
		}
		select {
		case r.sem <- struct{}{}:
		default:
			return started, nil // at the bound; the next poll continues
		}
		r.mu.Lock()
		r.inflight[key] = struct{}{}
		r.mu.Unlock()
		r.wg.Add(1)
		started++
		go r.drive(key, ref)
	}
	return started, nil
}

func (r *Runner) drive(key string, ref RunRef) {
	defer r.wg.Done()
	defer func() { <-r.sem }()
	final, err := r.Worker.Run(r.workCtx, ref.Tenant, ref.ID, ref.PlanHash)
	r.mu.Lock()
	delete(r.inflight, key)
	if err != nil && r.workCtx.Err() == nil && !final.State.Terminal() {
		f := r.failures[key]
		f.n++
		d := time.Duration(1<<min(f.n, 6)) * 5 * time.Second // 10s .. 5m20s
		f.until = r.clock().Add(min(d, 5*time.Minute))
		r.failures[key] = f
	} else {
		delete(r.failures, key)
	}
	r.mu.Unlock()
	if err != nil {
		r.logf("action run %s tenant %s: stopped (%s), state %s", ref.ID, ref.Tenant, ErrorKind(err), final.State)
		return
	}
	r.logf("action run %s tenant %s: state %s", ref.ID, ref.Tenant, final.State)
}

// Wait blocks until every dispatched run returns.
func (r *Runner) Wait() { r.wg.Wait() }

// Run polls until ctx is cancelled, then lets in-flight runs finish for
// Grace and cancels them after that. It returns when all workers have.
func (r *Runner) Run(ctx context.Context) {
	workCtx, cancelWork := context.WithCancel(context.Background())
	defer cancelWork()
	r.init(workCtx)
	interval := r.Interval
	if interval <= 0 {
		interval = 5 * time.Second
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		if _, err := r.Poll(ctx); err != nil && ctx.Err() == nil {
			r.logf("action runner: poll failed (%s)", ErrorKind(err))
		}
		select {
		case <-ctx.Done():
			grace := r.Grace
			if grace <= 0 {
				grace = 20 * time.Second
			}
			done := make(chan struct{})
			go func() { r.wg.Wait(); close(done) }()
			select {
			case <-done:
			case <-time.After(grace):
				cancelWork()
				<-done
			}
			return
		case <-tick.C:
		}
	}
}
