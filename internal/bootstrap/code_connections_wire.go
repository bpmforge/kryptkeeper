// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kryptkeeper/internal/codefetch"
	"kryptkeeper/internal/codeinventory"
	"kryptkeeper/internal/codescan/rules"
	"kryptkeeper/internal/gitprovider"
	"kryptkeeper/internal/logging"
)

// W45-05w (D-370, D-372): the hub-scheduled repository scan service. The
// feature is read at start-up and, once on, again on every tick: turning it
// off stops new work at once, turning it on needs a restart (the setting is
// RestartRequired) because the scheduler is only built when it is on.

const (
	codeScanWorkDir = "codescan-jobs"
	// codeScanJitter spreads a connection's repositories after its tick so a
	// large connection does not start every download at the same second.
	codeScanJitter = 10 * time.Minute
)

// CodeScanOptions are the inputs of NewCodeScanService that tests replace.
// The zero value is production: the hub binary is the scanner child and the
// job directories sit under KRYPTKEEPER_DATA_DIR.
type CodeScanOptions struct {
	// ScannerVersion is the hub's version, the one the child reports.
	ScannerVersion string
	Config         ConfigStore
	DataDir        string
	Binary         string
	ScanArgs       []string // test re-exec helper; empty means "scan code"
	HTTPClient     *http.Client
	Log            *slog.Logger
	// NoJitter starts scheduled jobs at once; tests only, a scan is otherwise
	// spread over up to codeScanJitter after its tick.
	NoJitter bool
}

// CodeScanService owns the scheduler's lifetime. With the feature off it
// holds no scheduler and does nothing.
type CodeScanService struct {
	sched  *codeinventory.Scheduler
	cancel context.CancelFunc
	done   chan struct{}
}

// NewCodeScanService builds the scheduler when code_scan.scheduled.enabled is
// on. It returns a service with no scheduler when the flag is off or the
// crypto inventory (the database the scans are stored in) is not available.
func NewCodeScanService(crypto *CryptoInventoryService, opts CodeScanOptions) (*CodeScanService, error) {
	if opts.Config == nil {
		opts.Config = newConfigStoreFromEnv()
	}
	ctx := context.Background()
	on, err := CodeScanScheduledEnabled(ctx, opts.Config)
	if err != nil {
		return nil, fmt.Errorf("code scan: read enabled setting: %w", err)
	}
	if !on || crypto == nil || crypto.Store == nil {
		return &CodeScanService{}, nil
	}
	conc, _ := CodeScanScheduledConcurrency(ctx, opts.Config)

	db, postgres := crypto.Store.Handle()
	store := codeinventory.NewStore(db, postgres, crypto.Store)
	conns, jobs := codeinventory.NewConnectionStore(db, postgres), codeinventory.NewJobStore(db, postgres)
	for _, ensure := range []func(context.Context) error{store.EnsureSchema, conns.EnsureSchema, jobs.EnsureSchema} {
		if err := ensure(ctx); err != nil {
			return nil, err
		}
	}

	binary := opts.Binary
	if binary == "" {
		if binary, err = os.Executable(); err != nil {
			return nil, fmt.Errorf("code scan: locate the hub binary: %w", err)
		}
	}
	dataDir := opts.DataDir
	if dataDir == "" {
		dataDir = os.Getenv("KRYPTKEEPER_DATA_DIR")
	}
	if dataDir == "" {
		dataDir = "./data"
	}
	workRoot, err := filepath.Abs(filepath.Join(dataDir, codeScanWorkDir))
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(workRoot, 0o700); err != nil {
		return nil, fmt.Errorf("code scan: work directory: %w", err)
	}
	log := opts.Log
	if log == nil {
		log = slog.Default()
	}
	jitter := codeScanJitter
	if opts.NoJitter {
		jitter = 0
	}
	set := codeinventory.Settings{
		Enabled: true, Concurrency: conc, Jitter: jitter,
		ScannerVersion: opts.ScannerVersion,
	}
	// The child is this binary, so its rule set is the embedded one. Without
	// a version the scheduler never skips a repository as unchanged.
	if rs, err := rules.Load(); err == nil {
		set.RulesetVersion = rs.RulesetVersion
	} else {
		log.Warn("code scan: rule set version unavailable; every scan will run in full")
	}

	sched, err := codeinventory.NewScheduler(codeinventory.SchedulerDeps{
		Connections: conns, Jobs: jobs,
		Providers: codeProviderFactory(opts.HTTPClient),
		Tokens:    codeTokenResolver(crypto.creds),
		Runner:    &codefetch.Runner{Binary: binary, WorkRoot: workRoot, ScanArgs: opts.ScanArgs, Log: log},
		Ingest:    store,
		Settings:  set,
		Enabled: func(ctx context.Context) bool {
			on, err := CodeScanScheduledEnabled(ctx, opts.Config)
			return err == nil && on
		},
		Log: log,
	})
	if err != nil {
		return nil, err
	}
	return &CodeScanService{sched: sched}, nil
}

// Start runs the scheduler in the background. It does nothing with the
// feature off.
func (s *CodeScanService) Start() {
	if s == nil || s.sched == nil || s.cancel != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel, s.done = cancel, make(chan struct{})
	go func() {
		defer close(s.done)
		if err := s.sched.Run(ctx); err != nil {
			logging.Warnf("code scan scheduler stopped: %v", err)
		}
	}()
}

// Stop ends the scheduler and waits for running scans to finish.
func (s *CodeScanService) Stop() {
	if s == nil || s.cancel == nil {
		return
	}
	s.cancel()
	<-s.done
	s.cancel = nil
}

// Scheduler is the scheduler for tests that drive ticks directly; nil with
// the feature off.
func (s *CodeScanService) Scheduler() *codeinventory.Scheduler {
	if s == nil {
		return nil
	}
	return s.sched
}

// enqueuer is what the API's "scan now" uses. It is a true nil interface with
// the feature off so the route answers not_supported.
func (s *CodeScanService) enqueuer() ScanEnqueuer {
	if s == nil || s.sched == nil {
		return nil
	}
	return s.sched
}

// WithCodeScan hands the API the scheduler's enqueuer.
func WithCodeScan(s *CodeScanService) ServerOption {
	return func(c *ServerConfig) { c.codeScan = s }
}

// codeProviderFactory builds a connection's provider client with its archive
// cap. Redirects are limited to the provider's API host (and GitHub's
// codeload host), which gitprovider derives from the connection itself: a
// forge serves its archives from the host it was configured with.
func codeProviderFactory(hc *http.Client) codeinventory.ProviderFactory {
	if hc == nil {
		hc = gitprovider.NewHTTPClient()
	}
	return func(conn codeinventory.Connection, token string) (gitprovider.Client, error) {
		return gitprovider.New(gitprovider.Config{
			Provider: conn.Provider, BaseURL: conn.BaseURL, Token: token,
			MaxArchiveMB: conn.MaxArchiveMB, HTTPClient: hc,
		})
	}
}

// codeTokenResolver resolves a connection's credential for one job through
// the outbound credential store (which also reads credential sources, D-324).
// The token is returned to the caller's stack only and every error is the
// same fixed text.
func codeTokenResolver(creds OutboundCredentialStore) codeinventory.TokenResolver {
	return func(ctx context.Context, conn codeinventory.Connection) (string, error) {
		return resolveCodeToken(ctx, creds, conn)
	}
}

func resolveCodeToken(ctx context.Context, creds OutboundCredentialStore, conn codeinventory.Connection) (string, error) {
	if _, err := codeCredentialMeta(ctx, creds, conn.Tenant, conn.CredentialRef); err != nil {
		return "", err
	}
	raw, err := creds.Resolve(ctx, conn.CredentialRef)
	if err != nil {
		return "", errCodeCredential
	}
	tok := strings.TrimSpace(string(raw))
	if tok == "" {
		return "", errCodeCredential
	}
	return tok, nil
}
