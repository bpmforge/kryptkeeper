// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"sync"
	"time"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/logging"
)

// actingDeps is everything the acting wiring needs from main.
type actingDeps struct {
	DB         *sql.DB
	IsPostgres bool
	Auth       *bootstrap.Authenticator
	Roles      *bootstrap.CustomRoleStore
	Audit      bootstrap.AuditProvider
	Config     bootstrap.ConfigStore
	Pending    bootstrap.PendingActionStore
	// Gate re-checks the tenant switch, the kill switch and Blocked before each
	// forward step of a host or credential run. Built by actingQueueOptions.
	Gate *bootstrap.HostGate
	// Leader, when set, restricts the run worker to the HA lease holder.
	Leader func(ctx context.Context, name string, lease time.Duration) (bool, error)
}

const actionRunnerLease = 30 * time.Second

// actingQueueOptions wires 1.8 acting (W46-05, W46-10): the approval queue
// executors, the run API and the background run worker. It returns the server
// option and a stop function that cancels the worker and waits for in-flight
// runs (a grace period, then it interrupts them; an interrupted run resumes at
// its last recorded step on the next start).
//
// Without a core database or a credential store there is nothing to act with
// and nothing to follow, so it returns (nil, no-op). With the kill switch set
// the queue is not mounted, so acting proposals are refused at create time,
// but the run API and the worker still start: a run a crash left mid-way is
// stopped and rolled back, not abandoned.
func actingQueueOptions(d actingDeps) (bootstrap.ServerOption, func()) {
	noop := func() {}
	if d.DB == nil {
		return nil, noop
	}
	creds := bootstrap.NewActionCredentialsFromEnv(d.DB, d.IsPostgres)
	if creds == nil {
		logging.Info("acting disabled: no credential store is configured")
		return nil, noop
	}
	killed := bootstrap.ActionsKilled()
	if killed {
		logging.Infof("acting disabled by %s; only the run API and the drain of unfinished runs stay on", bootstrap.ActionsDisabledEnv)
	}
	clients := &actClients{creds: creds}
	reg, err := clients.registerProviders()
	if err != nil {
		logging.Warnf("acting disabled: registering executors failed (%v)", err)
		return nil, noop
	}
	// The host and credential types (step-down, rotation, retire) have no
	// crypto source: their gate is the tenant switch, the kill switch, the
	// resource's own checks and its caps. Without the stores it reads from, the
	// gate refuses them all.
	hosts := &bootstrap.HostGate{Settings: creds.Write.Settings, Config: d.Config}
	if res := bootstrap.NewManagedHostResourcesFromEnv(); res != nil {
		hosts.Resources = res
	}
	d.Gate = hosts
	stopRotate, err := registerCredRotate(reg, d)
	if err != nil {
		logging.Warnf("credential rotation disabled: registering the action failed (%v)", err)
		stopRotate = noop
	}
	runs := cryptoact.NewStore(d.DB, d.IsPostgres)
	stopStepdown, err := registerStepdown(reg, d, runs)
	if err != nil {
		logging.Warnf("step-down disabled: registering the actions failed (%v)", err)
		stopStepdown = noop
	}
	api := &bootstrap.ActionRunsAPI{
		Auth: d.Auth, Roles: d.Roles, Runs: runs, Registry: reg, Pending: d.Pending, Audit: d.Audit,
		Gate:  creds.Gate,
		Hosts: hosts,
		Grace: bootstrap.ActionRollbackGrace(d.Config),
	}
	creds.Targets.Config = d.Config // per-source default-encryption key and rotation period
	// The proposal routes (suggestions, dry run, propose, test write access) and
	// the settings routes answer even with the kill switch set: they report
	// kill_switch / not_enabled and refuse to propose, and the settings routes
	// still let an operator switch things off. Probe is nil until a provider
	// probe exists: "Test write access" answers cannot_tell.
	opts := []bootstrap.ServerOption{
		bootstrap.WithActionRunsAPI(api),
		bootstrap.WithActionProposals(&bootstrap.ActionProposalDeps{
			Auth: d.Auth, Roles: d.Roles, Audit: d.Audit, Registry: reg, Settings: creds.Write.Settings,
			Pending: d.Pending, Inventory: creds.Sources, Config: d.Config, Creds: creds.Write, Hosts: hosts,
		}),
		bootstrap.WithActionSettingsAPI(&bootstrap.ActionSettingsAPI{
			Auth: d.Auth, Roles: d.Roles, Audit: d.Audit, Settings: creds.Write.Settings, Creds: creds.Write,
			Targets: creds.Targets, Pending: d.Pending, Config: d.Config,
		}),
	}
	if !killed {
		q := &bootstrap.ActingQueue{Registry: reg, Runs: runs, Freshness: cryptoact.DefaultFreshness,
			Settings: creds.Write.Settings, Hosts: hosts, Config: d.Config}
		opts = append(opts, q.ServerOptions()...)
	}

	worker := &cryptoact.Worker{
		Store: runs, Registry: reg, Killed: bootstrap.ActionsKilled,
		VerifyWindow: cryptoact.DefaultVerifyWindow,
		OnAttention:  needsAttentionHook(d.Audit),
	}
	// SQLite serialises writers, so it gets fewer parallel runs than Postgres.
	// Grace stays under the hub's drain window (the stop runs from the drain hook).
	runner := &cryptoact.Runner{Store: runs, Worker: worker, Logf: logging.Infof, MaxConcurrent: 2, Grace: 8 * time.Second}
	if d.IsPostgres {
		runner.MaxConcurrent = 4
	}
	if d.Leader != nil {
		runner.Leader = func(ctx context.Context) bool {
			ok, err := d.Leader(ctx, "action-runner", actionRunnerLease)
			return err == nil && ok
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); runner.Run(ctx) }()
	var once sync.Once
	stop := func() { once.Do(func() { cancel(); <-done; stopRotate(); stopStepdown() }) }

	return func(c *bootstrap.ServerConfig) {
		for _, o := range opts {
			o(c)
		}
	}, stop
}

// needsAttentionHook records a run that ended needs_attention (rollback
// failed): an audit row with outcome failure and a warning line. No finding
// or notification seam exists for acting yet, so the audit row (which the
// SIEM forwarder and the audit export carry) is the operator's signal. The
// run carries error classes only; ids and state names are all that is logged.
func needsAttentionHook(audit bootstrap.AuditProvider) func(context.Context, cryptoact.Run) {
	return func(ctx context.Context, r cryptoact.Run) {
		resource, actionType := "", ""
		if p, err := r.Plan(); err == nil {
			resource, actionType = p.Resource.ID, p.ActionType
		}
		logging.Warnf("action run %s tenant %s needs attention: error_class=%s action_type=%s", r.ID, r.Tenant, r.ErrorClass, actionType)
		if audit == nil {
			return
		}
		summary, _ := json.Marshal(map[string]string{"state": string(r.State), "error_class": r.ErrorClass, "action_type": actionType, "resource": resource})
		if err := audit.AppendEntry(ctx, bootstrap.AuditEntry{
			Timestamp: time.Now().UTC().Format(time.RFC3339), Action: "action.run.needs_attention",
			ActorType: "system", ActorID: "action-worker", ResourceType: "action-run", ResourceID: r.ID,
			Outcome: bootstrap.AuditOutcomeFailure, ChangeSummary: string(summary), Tenant: r.Tenant,
		}); err != nil {
			logging.Warnf("action run %s: audit append failed: %v", r.ID, err)
		}
	}
}
