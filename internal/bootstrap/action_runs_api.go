// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/logging"
)

// W46-10 (D-381, D-383, D-384): the read API of action runs and the undo
// request. Approving an acting proposal already answers 202 with the run id
// (handlers_pending_actions.go); this file lets an approver follow that run
// and, after it is done, propose its undo.
//
// A run view shows what the run store holds: state, the frozen plan the
// approver approved (identifiers and short state strings, validated free of
// secret-shaped keys and PEM text when it was proposed), step records with
// error classes, the verify result (field names, never values) and the
// undo record. It never holds a credential, a provider message or a key.

// Audit actions of this API.
const (
	actionRunUndoAuditAction = "action.run.undo_propose"
	actionRunResource        = "action-run"
)

// ActionRunsAPI serves GET /api/v1/actions/runs, GET /runs/{id} and
// POST /runs/{id}/undo.
type ActionRunsAPI struct {
	Auth     *Authenticator
	Roles    *CustomRoleStore
	Runs     *cryptoact.Store
	Registry *cryptoact.Registry
	Pending  PendingActionStore
	Audit    AuditProvider
	// Gate answers whether acting is available for a source (kill switch,
	// tenant, source, write credential). Nil refuses undo proposals.
	Gate func(ctx context.Context, tenant, sourceID string) (ActionAvailability, error)
	// Hosts is the gate of the 1.9 host and credential types, which have no
	// source. Nil refuses their undo proposals.
	Hosts *HostGate
	// Grace is the rollback grace period (D-384, default 24 hours).
	Grace func(ctx context.Context) time.Duration
	Now   func() time.Time // test seam
}

func (a *ActionRunsAPI) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *ActionRunsAPI) grace(ctx context.Context) time.Duration {
	if a.Grace != nil {
		if g := a.Grace(ctx); g > 0 {
			return g
		}
	}
	return ActionDefaultRollbackHours * time.Hour
}

// Register mounts the routes on mux.
func (a *ActionRunsAPI) Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/actions/runs", a.list)
	mux.HandleFunc("/api/v1/actions/runs/", func(w http.ResponseWriter, r *http.Request) {
		id, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/actions/runs/"), "/")
		switch {
		case id == "" || strings.Contains(rest, "/") || (rest != "" && rest != "undo"):
			writeNotFound(w, "action run not found")
		case rest == "undo":
			a.undo(w, r, id)
		default:
			a.get(w, r, id)
		}
	})
}

// actionRunView is one run as an API answer. Plan is set on the detail view
// only. CanUndo is true while the run is done, inside the grace period and
// of a class that can be inverted.
type actionRunView struct {
	ID            string                  `json:"id"`
	State         cryptoact.State         `json:"state"`
	ActionType    string                  `json:"action_type"`
	Class         cryptoact.Class         `json:"class"`
	Resource      cryptoact.Resource      `json:"resource"`
	ApprovalID    string                  `json:"approval_id"`
	PlanHash      string                  `json:"plan_hash"`
	Plan          *cryptoact.Plan         `json:"plan,omitempty"`
	Steps         []cryptoact.StepRecord  `json:"steps"`
	Verify        *cryptoact.VerifyResult `json:"verify,omitempty"`
	Undo          []cryptoact.StepRecord  `json:"undo"`
	ErrorClass    string                  `json:"error_class,omitempty"`
	CreatedAt     string                  `json:"created_at"`
	StartedAt     string                  `json:"started_at,omitempty"`
	FinishedAt    string                  `json:"finished_at,omitempty"`
	CanUndo       bool                    `json:"can_undo"`
	UndoableUntil string                  `json:"undoable_until,omitempty"`
	// Preview labels a run whose executor is Preview (cryptoact.IsPreview).
	Preview bool `json:"preview"`
}

func (a *ActionRunsAPI) view(ctx context.Context, r cryptoact.Run, detail bool) actionRunView {
	v := actionRunView{
		ID: r.ID, State: r.State, ApprovalID: r.ApprovalID, PlanHash: r.PlanHash,
		Steps: nonNilSteps(r.Steps), Verify: r.Verify, Undo: nonNilSteps(r.Undo), ErrorClass: r.ErrorClass,
		CreatedAt: r.CreatedAt.UTC().Format(cryptoact.TimeFormat),
	}
	if r.StartedAt != nil {
		v.StartedAt = r.StartedAt.UTC().Format(cryptoact.TimeFormat)
	}
	if r.FinishedAt != nil {
		v.FinishedAt = r.FinishedAt.UTC().Format(cryptoact.TimeFormat)
	}
	p, err := r.Plan()
	if err == nil {
		v.ActionType, v.Class, v.Resource = p.ActionType, p.Class, p.Resource
		if detail {
			v.Plan = &p
		}
		if a.Registry != nil {
			if act, err := a.Registry.Get(p.ActionType); err == nil {
				v.Preview = cryptoact.IsPreview(ctx, act, r.Tenant, p)
			}
		}
		if r.State == cryptoact.StateDone && r.FinishedAt != nil && a.invertible(p) {
			until := a.undoDeadline(ctx, r, p)
			v.UndoableUntil = until.UTC().Format(cryptoact.TimeFormat)
			v.CanUndo = a.now().Before(until)
		}
	}
	return v
}

// invertible says whether a done run of p may be undone through a new
// proposal: any class A plan, and a class B plan of an action that defines its
// own undo (cryptoact.ReversibleB) and is not itself an undo run.
func (a *ActionRunsAPI) invertible(p cryptoact.Plan) bool {
	switch {
	case p.Class == cryptoact.ClassA:
		return true
	case p.Class == cryptoact.ClassB && !cryptoact.IsInverted(p) && a.Registry != nil:
		act, err := a.Registry.Get(p.ActionType)
		return err == nil && cryptoact.IsInvertibleB(act)
	}
	return false
}

// undoDeadline is the end of the undo window: the rollback grace after the run
// finished, and for a class B plan no later than the time its old object is
// kept until (RetainUntil), after which there is nothing to go back to.
func (a *ActionRunsAPI) undoDeadline(ctx context.Context, r cryptoact.Run, p cryptoact.Plan) time.Time {
	until := r.FinishedAt.Add(a.grace(ctx))
	if p.Class == cryptoact.ClassB {
		if keep, err := time.Parse(cryptoact.TimeFormat, p.RetainUntil); err == nil && keep.Before(until) {
			until = keep
		}
	}
	return until
}

func nonNilSteps(s []cryptoact.StepRecord) []cryptoact.StepRecord {
	if s == nil {
		return []cryptoact.StepRecord{}
	}
	return s
}

func runTenant(pd AuthPrincipal) string {
	if pd.Tenant == "" {
		return DefaultTenant
	}
	return pd.Tenant
}

// readGate authenticates and requires the permission the crypto estate reads
// use: key.manage or report.read, or an admin. The mcp-agent role holds
// neither, so it reads runs only through a role the operator grants it.
func (a *ActionRunsAPI) readGate(w http.ResponseWriter, r *http.Request, action, id string) (AuthPrincipal, bool) {
	pd, err := a.Auth.AuthenticatePrincipalDetails(r, time.Now())
	if err != nil {
		emitAuditEvent(r, a.Audit, "", action, actionRunResource, id, AuditOutcomeDenied)
		writeUnauthorized(w)
		return AuthPrincipal{}, false
	}
	perms, admin := principalPermissions(pd, a.Roles)
	if !admin && !perms["key.manage"] && !perms["report.read"] {
		emitAuditEvent(r, a.Audit, pd.ID, action, actionRunResource, id, AuditOutcomeDenied)
		writeForbidden(w, "key.manage or report.read permission required")
		return AuthPrincipal{}, false
	}
	if a.Runs == nil {
		writeServiceUnavailable(w, "actions are not available on this hub")
		return AuthPrincipal{}, false
	}
	return pd, true
}

func (a *ActionRunsAPI) list(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	pd, ok := a.readGate(w, r, "action.run.list", "-")
	if !ok {
		return
	}
	q := r.URL.Query()
	var state cryptoact.State
	if s := strings.TrimSpace(q.Get("state")); s != "" {
		state = cryptoact.State(s)
		if !knownRunState(state) {
			writeBadRequest(w, "unknown state")
			return
		}
	}
	limit, offset := 50, 0
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 200 {
			writeBadRequest(w, "limit must be 1 to 200")
			return
		}
		limit = n
	}
	if s := q.Get("offset"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 {
			writeBadRequest(w, "offset must be 0 or more")
			return
		}
		offset = n
	}
	runs, err := a.Runs.List(r.Context(), runTenant(pd), state, limit, offset)
	if err != nil {
		logging.Warnf("action runs: list failed")
		writeServiceUnavailable(w, "list failed")
		return
	}
	out := make([]actionRunView, 0, len(runs))
	for _, run := range runs {
		out = append(out, a.view(r.Context(), run, false))
	}
	writeJSONData(w, out)
}

func knownRunState(s cryptoact.State) bool {
	switch s {
	case cryptoact.StateApproved, cryptoact.StateRunning, cryptoact.StateVerifying, cryptoact.StateDone,
		cryptoact.StateRollingBack, cryptoact.StateRolledBack, cryptoact.StateNeedsAttention,
		cryptoact.StatePreconditionFailed, cryptoact.StateCancelled:
		return true
	}
	return false
}

// getRun loads a run of the caller's tenant. Another tenant's run, an
// unknown id and a store error read alike to the caller except the last,
// which is a 503; the first two are both 404.
func (a *ActionRunsAPI) getRun(w http.ResponseWriter, r *http.Request, pd AuthPrincipal, id, auditAction string) (cryptoact.Run, bool) {
	run, err := a.Runs.Get(r.Context(), runTenant(pd), id)
	switch {
	case errors.Is(err, cryptoact.ErrRunNotFound):
		if auditAction != "" {
			emitAuditEvent(r, a.Audit, pd.ID, auditAction, actionRunResource, id, AuditOutcomeFailure)
		}
		writeNotFound(w, "action run not found")
		return cryptoact.Run{}, false
	case err != nil:
		logging.Warnf("action runs: get failed")
		writeServiceUnavailable(w, "lookup failed")
		return cryptoact.Run{}, false
	}
	return run, true
}

func (a *ActionRunsAPI) get(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	pd, ok := a.readGate(w, r, "action.run.read", id)
	if !ok {
		return
	}
	run, ok := a.getRun(w, r, pd, id, "")
	if !ok {
		return
	}
	writeJSONData(w, a.view(r.Context(), run, true))
}

// mayProposeUndo mirrors the write gate's rule for a proposal (permPropose):
// an admin, or a role holding any permission that is not a read. The
// mcp-agent and requester roles never propose an undo of an acting run.
func mayProposeUndo(pd AuthPrincipal, perms map[string]bool, admin bool) bool {
	switch strings.TrimSpace(pd.Role) {
	case RoleMCPAgent, RoleRequester:
		return false
	}
	if admin {
		return true
	}
	for p := range perms {
		if !strings.HasSuffix(p, ".read") {
			return true
		}
	}
	return false
}

const undoRationalePrefix = "undo of action run "

// undo is POST /api/v1/actions/runs/{id}/undo. Per D-383 it does not execute
// anything: it files a new proposal of the run's own action type whose plan is
// the inverted plan, and the usual approval (hash, quorum, no self-approval)
// applies. It answers 201 with the pending action's id and plan hash.
func (a *ActionRunsAPI) undo(w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	pd, err := a.Auth.AuthenticatePrincipalDetails(r, time.Now())
	if err != nil {
		emitAuditEvent(r, a.Audit, "", actionRunUndoAuditAction, actionRunResource, id, AuditOutcomeDenied)
		writeUnauthorized(w)
		return
	}
	perms, admin := principalPermissions(pd, a.Roles)
	if !mayProposeUndo(pd, perms, admin) {
		emitAuditEvent(r, a.Audit, pd.ID, actionRunUndoAuditAction, actionRunResource, id, AuditOutcomeDenied)
		writeForbidden(w, "a role that may write can propose an undo; the mcp-agent and requester roles cannot")
		return
	}
	if a.Runs == nil || a.Pending == nil || a.Registry == nil {
		writeServiceUnavailable(w, "actions are not available on this hub")
		return
	}
	run, ok := a.getRun(w, r, pd, id, actionRunUndoAuditAction)
	if !ok {
		return
	}
	fail := func(code int, msg string) {
		emitAuditEvent(r, a.Audit, pd.ID, actionRunUndoAuditAction, actionRunResource, id, AuditOutcomeFailure)
		writeErrorEnvelope(w, code, "conflict", msg)
	}
	if run.State != cryptoact.StateDone {
		fail(http.StatusConflict, "only a done run can be undone; a failed run was rolled back automatically")
		return
	}
	plan, err := run.Plan()
	if err != nil || run.FinishedAt == nil {
		fail(http.StatusConflict, "the run record cannot be undone")
		return
	}
	if !a.now().Before(a.undoDeadline(r.Context(), run, plan)) {
		fail(http.StatusConflict, "the rollback grace period has passed")
		return
	}
	if hostActingType(plan.ActionType) {
		if a.Hosts == nil {
			writeServiceUnavailable(w, "actions are not available on this hub")
			return
		}
		if err := a.Hosts.Check(r.Context(), run.Tenant, plan, a.now(), false); err != nil {
			if errors.Is(err, errActingNotEnabled) {
				fail(http.StatusConflict, "actions are not enabled for this resource: "+strings.TrimPrefix(err.Error(), errActingNotEnabled.Error()+": "))
			} else if errors.Is(err, errHostBlocked) || errors.Is(err, errHostNotFound) {
				fail(http.StatusConflict, err.Error())
			} else {
				writeServiceUnavailable(w, "settings lookup failed")
			}
			return
		}
	} else {
		if a.Gate == nil {
			writeServiceUnavailable(w, "actions are not available on this hub")
			return
		}
		av, err := a.Gate(r.Context(), run.Tenant, plan.Resource.SourceID)
		if err != nil {
			writeServiceUnavailable(w, "settings lookup failed")
			return
		}
		if !av.Allowed {
			fail(http.StatusConflict, "actions are not enabled for this source: "+av.Missing)
			return
		}
	}
	inv, err := cryptoact.InvertedPlanFor(plan, a.now(), func(t string) bool {
		act, gerr := a.Registry.Get(t)
		return gerr == nil && cryptoact.IsInvertibleB(act)
	})
	if err != nil {
		fail(http.StatusConflict, "this run cannot be undone: "+undoReason(err))
		return
	}
	params, err := BuildActingProposalParams(inv)
	if err != nil {
		fail(http.StatusConflict, "the undo plan is invalid")
		return
	}
	if err := ValidateActingProposal(a.Registry, inv.ActionType, params); err != nil {
		fail(http.StatusConflict, "this hub cannot execute the undo of this action type")
		return
	}
	rationale := undoRationalePrefix + run.ID
	// The duplicate check and the create are one step inside this hub, as they
	// are for a proposal: two racing requests must not file two undo proposals.
	actionProposeMu.Lock()
	defer actionProposeMu.Unlock()
	open, err := a.Pending.List(r.Context(), "pending")
	if err != nil {
		writeServiceUnavailable(w, "queue lookup failed")
		return
	}
	for _, p := range open {
		if p.Rationale == rationale && (p.Tenant == run.Tenant || (p.Tenant == "" && run.Tenant == DefaultTenant)) {
			fail(http.StatusConflict, "an undo proposal for this run is already waiting for approval: "+p.ID)
			return
		}
	}
	created, err := a.Pending.Create(r.Context(), PendingAction{
		ActionType: inv.ActionType, Params: params, Rationale: rationale,
		ProposedBy: pd.ID, Tenant: run.Tenant,
	})
	if err != nil {
		emitAuditEvent(r, a.Audit, pd.ID, actionRunUndoAuditAction, actionRunResource, id, AuditOutcomeFailure)
		writeServiceUnavailable(w, "create failed")
		return
	}
	hash, _ := inv.Hash() // audit detail only; the inverted plan was hashed when the proposal was created
	detail, _ := json.Marshal(map[string]string{"run_id": run.ID, "pending_action_id": created.ID, "plan_hash": hash, "resource": plan.Resource.ID})
	emitAuditEventDetail(r, a.Audit, pd.ID, actionRunUndoAuditAction, actionRunResource, id, AuditOutcomeSuccess, string(detail))
	writeJSONStatus(w, http.StatusCreated, struct {
		Data map[string]string `json:"data"`
	}{Data: map[string]string{"run_id": run.ID, "pending_action_id": created.ID, "plan_hash": hash}})
}

func undoReason(err error) string {
	if errors.Is(err, cryptoact.ErrNotUndoable) {
		return "its class is not inverted by this release"
	}
	return "its plan has no undo"
}
