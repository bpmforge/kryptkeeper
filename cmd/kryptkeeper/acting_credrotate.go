// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/credrotate"
	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/egress"
	"kryptkeeper/internal/logging"
)

// Wiring for scheduled and approved rotation of Kryptkeeper's own stored
// credentials (W47-04, W47-05, W47-06): the action type
// access.credential.rotate, class B. It joins the registry the 1.8 acting
// code builds, so the approval queue, the plan hash, the run worker and the
// refusals that match the access.* prefix (no break-glass approval, no MCP
// approval) apply to it unchanged.
//
// acting_queue.go calls registerCredRotate(reg, d) after the provider registry
// is built and stops it after the run worker has drained. The approval queue
// accepts the type (actingTypes18 in internal/bootstrap) and gates it through
// bootstrap.HostGate: a credential is its own resource, there is no per-source
// write credential. The scheduler only proposes for a tenant that has switched
// actions on (credGate), and every proposal still needs a second person.

// credRotateSchedulerOn starts the scheduled proposals and, on the same pass,
// the sweep that ends the grace period of earlier rotations (Rotator.Finalize,
// which destroys a replaced AppRole secret id's accessor before it drops the
// previous version). A tenant that has not enabled actions gets no proposal.
const credRotateSchedulerOn = true

const (
	credRotateInterval = time.Hour
	credRotateLease    = 2 * time.Hour
)

// errCredRotateSealer is what the Sealer answers when the hub has no credential
// passphrase: nothing can be sealed, so the action refuses to plan.
var errCredRotateSealer = errors.New("the outbound credential store has no passphrase configured")

type unwiredSealer struct{}

func (unwiredSealer) Seal([]byte) (string, error) { return "", errCredRotateSealer }
func (unwiredSealer) Open(string) ([]byte, error) { return nil, errCredRotateSealer }

// credSealer is the outbound credential store's own envelope, or a sealer that
// refuses when the hub has no passphrase.
func credSealer() credrotate.Sealer {
	if s := bootstrap.NewOutboundSealerFromEnv(); s != nil {
		return s
	}
	return unwiredSealer{}
}

// envelopeCheck makes the version store refuse an envelope the credential
// store key cannot open (GCM authenticates it), so plaintext that merely looks
// like base64 never reaches a column. It returns no plaintext and wipes it.
func envelopeCheck(s credrotate.Sealer) func(string) error {
	return func(envelope string) error {
		plain, err := s.Open(envelope)
		clear(plain)
		return err
	}
}

// registerCredRotate registers the action in reg and, when allowed, starts the
// scheduler. It returns a stop function; with no database it does nothing.
func registerCredRotate(reg *cryptoact.Registry, d actingDeps) (func(), error) {
	noop := func() {}
	if reg == nil || d.DB == nil {
		return noop, nil
	}
	sealer := credSealer()
	versions := credversions.NewStore(d.DB, d.IsPostgres, credversions.WithEnvelopeCheck(envelopeCheck(sealer)))
	targets := &credTargets{db: d.DB, postgres: d.IsPostgres}
	rot := &credrotate.Rotator{
		Versions: versions, Sealer: sealer, Targets: targets, Dialer: credrotate.SSHDialer{},
		HTTP: credRotateHTTP,
	}
	act := credrotate.NewAction(rot)
	// A done rotation can be undone through a new proposal while the previous
	// version is kept (cryptoact.ReversibleB): the same undo steps the run
	// itself takes, then a check that the restored credential logs in.
	if err := reg.Register(auditAction(gateAction(cryptoact.ReversibleB{Action: act, VerifyReverted: act.Verify, CanUndo: rot.UndoAllowed}, d.Gate), d.Audit)); err != nil {
		return noop, err
	}
	if !credRotateSchedulerOn || d.Pending == nil {
		return noop, nil
	}
	settings := bootstrap.NewActionSettingsStore(d.DB, d.IsPostgres)
	s := &credrotate.Scheduler{
		Inventory: &credInventory{db: d.DB, postgres: d.IsPostgres},
		Gate:      credGate{settings: settings},
		Queue:     &credQueue{pending: d.Pending, audit: d.Audit},
		Runs:      &credRuns{db: d.DB, postgres: d.IsPostgres},
		Planner:   act,
		Policies:  versions,
		Killed:    bootstrap.ActionsKilled,
		Finalize:  rot.Finalize,
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(credRotateInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if d.Leader != nil {
				if ok, err := d.Leader(ctx, "credential-rotation", credRotateLease); err != nil || !ok {
					continue
				}
			}
			rep, err := s.RunOnce(ctx)
			if err != nil {
				logging.Warnf("credential rotation scheduler: %v", err)
				continue
			}
			proposed := 0
			for _, dec := range rep.Decisions {
				if dec.Proposed {
					proposed++
				}
			}
			logging.Infof("credential rotation scheduler: %d proposed, %d skipped, %d not due, %d finalized", proposed, len(rep.Decisions)-proposed, rep.NotDue, rep.Finalized)
		}
	}()
	return func() { cancel(); <-done }, nil
}

func credRotateHTTP(string) *http.Client {
	return egress.NewClient(egress.PolicyFromEnv(egress.Policy{AllowPrivate: true, RequireHTTPS: true, Timeout: 30 * time.Second}))
}

// credQ rewrites ? placeholders for PostgreSQL.
func credQ(postgres bool, q string) string {
	if !postgres {
		return q
	}
	var b strings.Builder
	n := 0
	for _, r := range q {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// credTargets answers credrotate.Targets from the managed target table.
type credTargets struct {
	db       *sql.DB
	postgres bool
}

func (c *credTargets) Lookup(ctx context.Context, tenant, ref string) (credrotate.Target, error) {
	rows, err := c.db.QueryContext(ctx, credQ(c.postgres, `SELECT host, COALESCE(ssh_host_key, ''), COALESCE(blocked_kind, '')
		FROM managed_targets WHERE credential_ref = ? AND tenant = ?`), ref, tenant)
	if err != nil {
		return credrotate.Target{}, err
	}
	defer rows.Close()
	t := credrotate.Target{Tenant: tenant, Ref: ref}
	for rows.Next() {
		var host, key, blocked string
		if err := rows.Scan(&host, &key, &blocked); err != nil {
			return credrotate.Target{}, err
		}
		t.Targets++
		t.Host, t.HostKey = host, key
		if blocked != "" {
			t.Blocked = "blocked: " + blocked
		}
	}
	return t, rows.Err()
}

func (c *credTargets) TenantOf(ctx context.Context, ref string) (string, error) {
	var tenant string
	err := c.db.QueryRowContext(ctx, credQ(c.postgres, `SELECT tenant FROM outbound_credentials WHERE id = ?`), ref).Scan(&tenant)
	if errors.Is(err, sql.ErrNoRows) {
		return "", credrotate.ErrNotFound
	}
	return tenant, err
}

// credInventory lists the local credentials with a secret to age.
type credInventory struct {
	db       *sql.DB
	postgres bool
}

func (c *credInventory) Credentials(ctx context.Context) ([]credrotate.Credential, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT tenant, id, COALESCE(secret_changed_at, ''), COALESCE(secret_changed_approx, `+credFalse(c.postgres)+`), COALESCE(source, 'local')
		FROM outbound_credentials`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []credrotate.Credential
	for rows.Next() {
		var cr credrotate.Credential
		var changed, source string
		var approx any
		if err := rows.Scan(&cr.Tenant, &cr.Ref, &changed, &approx, &source); err != nil {
			return nil, err
		}
		cr.Local = source == "local"
		cr.SecretChangedAt, _ = time.Parse(time.RFC3339, changed)
		switch v := approx.(type) {
		case bool:
			cr.Approx = v
		case int64:
			cr.Approx = v != 0
		}
		out = append(out, cr)
	}
	return out, rows.Err()
}

func credFalse(postgres bool) string {
	if postgres {
		return "FALSE"
	}
	return "0"
}

// credGate is the tenant switch (D-379) and the kill switch.
type credGate struct {
	settings *bootstrap.ActionSettingsStore
}

func (g credGate) Enabled(ctx context.Context, tenant string) (bool, error) {
	if bootstrap.ActionsKilled() {
		return false, nil
	}
	return g.settings.TenantEnabled(ctx, tenant)
}

// credRuns says whether a rotation run holds a credential.
type credRuns struct {
	db       *sql.DB
	postgres bool
}

func (c *credRuns) Active(ctx context.Context, tenant, ref string) (bool, error) {
	var n int
	err := c.db.QueryRowContext(ctx, credQ(c.postgres, `SELECT COUNT(*) FROM action_runs
		WHERE tenant = ? AND resource_kind = ? AND resource_id = ? AND state IN ('approved', 'running', 'verifying', 'rolling_back')`),
		tenant, credrotate.ResourceKind, ref).Scan(&n)
	return n > 0, err
}

// credQueue reads and writes the approval queue as kryptkeeper-system.
type credQueue struct {
	pending bootstrap.PendingActionStore
	audit   bootstrap.AuditProvider
}

func (q *credQueue) OpenRotations(ctx context.Context, tenant string) ([]string, error) {
	list, err := q.pending.List(ctx, "pending")
	if err != nil {
		return nil, err
	}
	var refs []string
	for _, a := range list {
		t := a.Tenant
		if t == "" {
			t = bootstrap.DefaultTenant
		}
		if a.ActionType != credrotate.ActionType || t != tenant {
			continue
		}
		var p struct {
			Plan cryptoact.Plan `json:"plan"`
		}
		if err := json.Unmarshal(a.Params, &p); err == nil && p.Plan.Resource.ID != "" {
			refs = append(refs, p.Plan.Resource.ID)
		}
	}
	return refs, nil
}

func (q *credQueue) Propose(ctx context.Context, tenant string, plan cryptoact.Plan, rationale string) (string, error) {
	params, err := bootstrap.BuildActingProposalParams(plan)
	if err != nil {
		return "", err
	}
	created, err := q.pending.Create(ctx, bootstrap.PendingAction{
		ActionType: credrotate.ActionType, Params: params, ProposedBy: credrotate.SystemProposer, Tenant: tenant, Rationale: rationale,
	})
	if err != nil {
		return "", err
	}
	q.auditPropose(ctx, tenant, plan, created.ID)
	return created.ID, nil
}

// auditPropose writes the action.propose row a person's proposal gets from the
// proposals route, with the system principal as the actor.
func (q *credQueue) auditPropose(ctx context.Context, tenant string, plan cryptoact.Plan, id string) {
	if q.audit == nil {
		return
	}
	hash, _ := plan.Hash() // audit detail only; the proposal itself was validated and hashed when it was created
	detail, _ := json.Marshal(map[string]string{"action_type": plan.ActionType, "resource_id": plan.Resource.ID, "plan_hash": hash, "scheduled": "true"})
	if err := q.audit.AppendEntry(context.WithoutCancel(ctx), bootstrap.AuditEntry{
		Timestamp: time.Now().UTC().Format(time.RFC3339), Action: "action.propose", ActorType: "system", ActorID: credrotate.SystemProposer,
		ResourceType: "pending-action", ResourceID: id, Outcome: bootstrap.AuditOutcomeSuccess, ChangeSummary: string(detail), Tenant: tenant,
	}); err != nil {
		logging.Warnf("credential rotation: proposal audit append failed: %v", err)
	}
}
