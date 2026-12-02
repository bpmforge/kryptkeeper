// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"kryptkeeper/internal/logging"
)

// Credentials is a source's secret, resolved for one run and never stored here.
// An empty value means the ambient identity.
type Credentials struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
	SessionToken    string `json:"session_token"`

	// Azure: a client secret, or ready-made tokens for the vault and for
	// Resource Manager.
	TenantID        string `json:"tenant_id"`
	ClientID        string `json:"client_id"`
	ClientSecret    string `json:"client_secret"`
	Token           string `json:"token"`
	ManagementToken string `json:"management_token"`

	ServiceAccountJSON string `json:"service_account_json"`
}

// Collector reads one provider. Identity names the account, subscription or
// project the credentials act in; Collect reads metadata only.
type Collector interface {
	Provider() string
	Identity(ctx context.Context, src Source, creds Credentials) (string, error)
	Collect(ctx context.Context, src Source, creds Credentials) (Result, error)
}

// Run outcomes.
const (
	StatusOK      = "ok"
	StatusPartial = "partial"
	StatusFailed  = "failed"
)

// Error classes are the only failure detail a user is shown.
const (
	ClassAccessDenied     = "access_denied"
	ClassCredential       = "credential_unavailable"
	ClassIdentity         = "identity_unavailable"
	ClassIdentityMismatch = "identity_mismatch"
	ClassInvalidSource    = "invalid_source"
	ClassTimeout          = "timeout"
	ClassUnreachable      = "unreachable"
	ClassNotSupported     = "not_supported"
	ClassInternal         = "internal"
)

// ClassedError carries a user-safe class beside the detail for the server log.
type ClassedError struct {
	Class string
	Err   error
}

func (e *ClassedError) Error() string { return e.Class + ": " + e.Err.Error() }
func (e *ClassedError) Unwrap() error { return e.Err }

func errorClass(err error, fallback string) string {
	var c *ClassedError
	switch {
	case errors.As(err, &c):
		return c.Class
	case errors.Is(err, context.DeadlineExceeded):
		return ClassTimeout
	default:
		return fallback
	}
}

// RunReport is what one refresh did, for the audit row and the API.
type RunReport struct {
	Source     Source
	Status     string
	ErrorClass string
	Stats      Stats
	Trigger    string // "schedule" or the principal that asked
}

// ErrRunning means the source already has a refresh in flight.
var ErrRunning = errors.New("a refresh of this source is already running")

const (
	defaultRunTimeout = 10 * time.Minute
	defaultParallel   = 2
)

// Runner refreshes sources: one run per source at a time.
type Runner struct {
	Store      *Store
	Collectors map[string]Collector
	// Resolve returns the source's credentials, checking that its tenant may
	// still use them.
	Resolve func(ctx context.Context, src Source) (Credentials, error)
	// Applied is called after a run stored what it saw (status ok or partial).
	Applied func(ctx context.Context, src Source)
	// Report is called once per run, after the outcome is stored.
	Report func(ctx context.Context, r RunReport)
	// Gate, when set, must answer true before a scheduled sweep (HA lease).
	Gate    func(ctx context.Context) bool
	Now     func() time.Time
	Timeout time.Duration

	mu      sync.Mutex
	running map[string]bool
	stop    chan struct{}
	once    sync.Once
}

func (r *Runner) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

func (r *Runner) claim(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.running[id] {
		return false
	}
	if r.running == nil {
		r.running = map[string]bool{}
	}
	r.running[id] = true
	return true
}

func (r *Runner) release(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.running, id)
}

// Running reports whether a source has a refresh in flight.
func (r *Runner) Running(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.running[id]
}

// Run refreshes one source now and waits. The error is ErrRunning or a failure
// to store the outcome; a cloud failure is reported in the RunReport.
func (r *Runner) Run(ctx context.Context, src Source, trigger string) (RunReport, error) {
	if !r.claim(src.ID) {
		return RunReport{}, ErrRunning
	}
	defer r.release(src.ID)
	return r.run(ctx, src, trigger)
}

// RunAsync claims the source and refreshes it in the background, detached from
// the caller's context. ErrRunning means a refresh is already in flight.
func (r *Runner) RunAsync(ctx context.Context, src Source, trigger string) error {
	if !r.claim(src.ID) {
		return ErrRunning
	}
	detached := context.WithoutCancel(ctx)
	go func() {
		defer r.release(src.ID)
		if _, err := r.run(detached, src, trigger); err != nil {
			logging.Warnf("crypto source %s: %v", src.ID, err)
		}
	}()
	return nil
}

func (r *Runner) run(ctx context.Context, src Source, trigger string) (RunReport, error) {
	timeout := r.Timeout
	if timeout <= 0 {
		timeout = defaultRunTimeout
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	report := RunReport{Source: src, Status: StatusFailed, Trigger: trigger}
	identity, err := r.refresh(runCtx, src, &report)
	if err != nil {
		report.Status, report.ErrorClass = StatusFailed, errorClass(err, ClassInternal)
		identity = ""
		logging.Warnf("crypto source %s refresh failed: %v", src.ID, err)
	}
	// The outcome is stored even when the run used up its context.
	store, done := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer done()
	recordErr := r.Store.RecordRun(store, src.ID, report.Status, report.ErrorClass, identity, r.now())
	if r.Applied != nil && (report.Status == StatusOK || report.Status == StatusPartial) {
		r.Applied(store, src)
	}
	if r.Report != nil {
		r.Report(store, report)
	}
	return report, recordErr
}

// refresh returns the identity it verified.
func (r *Runner) refresh(ctx context.Context, src Source, report *RunReport) (identity string, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = &ClassedError{Class: ClassInternal, Err: fmt.Errorf("collector panic: %v", p)}
		}
	}()
	if err := src.Validate(os.Getenv(EndpointAllowEnv)); err != nil {
		return "", &ClassedError{Class: ClassInvalidSource, Err: err}
	}
	collector, ok := r.Collectors[src.Provider]
	if !ok {
		return "", &ClassedError{Class: ClassNotSupported, Err: fmt.Errorf("no collector for %q", src.Provider)}
	}
	var creds Credentials
	if r.Resolve != nil {
		if creds, err = r.Resolve(ctx, src); err != nil {
			return "", &ClassedError{Class: errorClass(err, ClassCredential), Err: err}
		}
	}
	identity, err = collector.Identity(ctx, src, creds)
	if err != nil {
		return "", &ClassedError{Class: errorClass(err, ClassIdentity), Err: err}
	}
	if identity == "" {
		return "", &ClassedError{Class: ClassIdentity, Err: errors.New("provider reported no identity")}
	}
	if src.CloudIdentity != "" && !strings.EqualFold(src.CloudIdentity, identity) {
		return "", &ClassedError{Class: ClassIdentityMismatch,
			Err: errors.New("the credentials act in a different account than the source is pinned to")}
	}
	result, err := collector.Collect(ctx, src, creds)
	if err != nil {
		return "", err
	}
	// A run that ran out of time did not see everything, whatever it says.
	if ctx.Err() != nil && !result.Partial() {
		result.ServiceErrors = append(result.ServiceErrors, ServiceError{Service: "run", Class: ClassTimeout})
	}
	for _, e := range result.ServiceErrors {
		logging.Warnf("crypto source %s: %s %s: %s: %s", src.ID, e.Service, e.Region, e.Class, e.Detail)
	}
	apply, done := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Minute)
	defer done()
	// The source may have been edited or deleted while the cloud was read; its
	// old answer must not land under the new settings.
	current, err := r.Store.GetSource(apply, Scope{Tenant: src.Tenant}, src.ID)
	if err != nil {
		return "", err
	}
	if current.UpdatedAt != src.UpdatedAt {
		return "", &ClassedError{Class: ClassInvalidSource, Err: errors.New("source changed during the run")}
	}
	stats, err := r.Store.Apply(apply, Refresh{Tenant: src.Tenant, SourceID: src.ID, Result: result, At: r.now()})
	if err != nil {
		return "", err
	}
	report.Stats = stats
	if result.Facts != nil && !result.Partial() {
		if err := r.Store.RecordFacts(apply, src.ID, result.Facts); err != nil {
			return "", err
		}
	}
	report.Status = StatusOK
	if result.Partial() {
		report.Status, report.ErrorClass = StatusPartial, result.ServiceErrors[0].Class
	}
	return identity, nil
}

// Due reports whether an enabled source should run at now.
func Due(src Source, now time.Time) bool {
	// A repository or host source is fed by uploads and has nothing to collect.
	if !src.Enabled || src.Provider == ProviderRepository || src.Provider == ProviderHost {
		return false
	}
	last, err := time.Parse(time.RFC3339, src.LastRunAt)
	if err != nil {
		return true
	}
	minutes := src.ScheduleMinutes
	if minutes < MinScheduleMinutes {
		minutes = DefaultScheduleMinutes
	}
	return !now.Before(last.Add(time.Duration(minutes) * time.Minute))
}

// RunDue refreshes every due source, a few at a time, and waits for them.
func (r *Runner) RunDue(ctx context.Context) {
	if r.Gate != nil && !r.Gate(ctx) {
		return
	}
	sources, err := r.Store.ListSources(ctx, Scope{All: true})
	if err != nil {
		logging.Warnf("crypto sources: list failed: %v", err)
		return
	}
	slots := make(chan struct{}, defaultParallel)
	var wg sync.WaitGroup
	for _, src := range sources {
		if !Due(src, r.now()) {
			continue
		}
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			if _, err := r.Run(ctx, src, "schedule"); err != nil && !errors.Is(err, ErrRunning) {
				logging.Warnf("crypto source %s: %v", src.ID, err)
			}
		}()
	}
	wg.Wait()
}

// Start sweeps for due sources now and then every interval until Stop.
func (r *Runner) Start(interval time.Duration) {
	r.stop = make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		<-r.stop
		cancel()
	}()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			r.RunDue(ctx)
			select {
			case <-ticker.C:
			case <-r.stop:
				return
			}
		}
	}()
}

// Stop ends the sweep loop and cancels runs it started.
func (r *Runner) Stop() {
	if r.stop == nil {
		return
	}
	r.once.Do(func() { close(r.stop) })
}
