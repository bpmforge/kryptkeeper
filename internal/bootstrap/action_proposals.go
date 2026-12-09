// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"kryptkeeper/internal/credrotate"
	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
	actaws "kryptkeeper/internal/cryptoact/aws"
	actazure "kryptkeeper/internal/cryptoact/azure"
	actgcp "kryptkeeper/internal/cryptoact/gcp"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
	"kryptkeeper/internal/logging"
	"kryptkeeper/internal/stepdown"
)

// W46-04 (D-379, D-380, D-384): propose a fix from a finding. A request names
// an inventory asset and an acting type; the hub derives the source and the
// resource from its own inventory (so a client can never name a resource the
// source does not list), runs the registered action's read-only Plan, and
// stores the frozen plan and its hash as a pending action. No endpoint here
// approves, executes or returns a credential. The plan is never taken from
// the client.
//
// Routes (exact patterns; RegisterActionProposalRoutes mounts them):
//
//	GET  /api/v1/actions/suggestions?asset_id=   suggested fixes for an asset
//	POST /api/v1/actions/dry-run                 plan, plan hash, warning
//	POST /api/v1/actions/proposals               dry run + pending action
//	POST /api/v1/actions/test-write-access       "Test write access" for a source

// The caps of D-384 that this file enforces, named in the 429 answer.
const (
	capOpenPerSource = "open_proposals_per_source"
	capRunsPerDay    = "runs_per_day_per_source"
	capOnePerRes     = "one_open_run_or_proposal_per_resource"

	actionProposalBodyMax = 16 << 10
	actionRationaleMax    = 500
)

// ActionProposalDeps are the collaborators of the proposals API. Every field
// but Config, Creds, Probe and Now is required; a missing one answers 503.
type ActionProposalDeps struct {
	Auth      *Authenticator
	Roles     *CustomRoleStore
	Audit     AuditProvider
	Registry  *cryptoact.Registry
	Settings  *ActionSettingsStore
	Pending   PendingActionStore
	Inventory *cryptoinventory.Store
	// Config supplies the D-384 limits; nil means the defaults.
	Config ConfigStore
	// Creds and Probe serve "Test write access". Probe is the seam the
	// provider probes (W46-06..08) plug into; nil answers cannot_tell.
	Creds *ActionWriteCredentials
	Probe WriteAccessProbe
	// Hosts is the gate of the 1.9 host and credential types (step-down,
	// rotation, retire). Without it they answer 503.
	Hosts *HostGate
	Now   func() time.Time
}

func (d *ActionProposalDeps) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// ref is the identifier the input names for its type, and whether the input
// is shaped for the type (a cloud type takes asset_id, a host or credential
// type takes resource_id, never both).
func (in ActionProposalInput) ref() (string, bool) {
	if hostActingType(in.ActionType) {
		return in.ResourceID, in.AssetID == ""
	}
	return in.AssetID, in.ResourceID == ""
}

func (d *ActionProposalDeps) ready() bool {
	return d != nil && d.Auth != nil && d.Registry != nil && d.Settings != nil && d.Pending != nil && d.Inventory != nil
}

// actionProposeMu makes the cap check and the insert one step inside this
// hub. It does not cover two hubs sharing a database; the unique active-run
// index (000407) still stops a second run on one resource.
var actionProposeMu sync.Mutex

// actionProposalError is a refusal with the status the API answers. Messages
// are fixed text: a provider's or a store's error text is never copied.
type actionProposalError struct {
	Status  int
	Code    string
	Message string
}

func (e *actionProposalError) Error() string { return e.Code + ": " + e.Message }

func apErr(status int, code, msg string) *actionProposalError {
	return &actionProposalError{Status: status, Code: code, Message: msg}
}

func apUnavailable() *actionProposalError {
	return apErr(http.StatusServiceUnavailable, "service_unavailable", "action proposals are unavailable")
}

// ActionPlanView is what a dry run returns.
type ActionPlanView struct {
	Plan     cryptoact.Plan `json:"plan"`
	PlanHash string         `json:"plan_hash"`
	// Warning is a blocking note the approver must accept, taken from the
	// plan (for example "cannot_confirm_writers_can_use_key").
	Warning string `json:"warning,omitempty"`
	// Suggested says a finding currently suggests this fix.
	Suggested   bool   `json:"suggested"`
	FindingCode string `json:"finding_code,omitempty"`
	// Preview says the executor that would run this plan is Preview.
	Preview bool `json:"preview"`
}

// ActionProposalResult is what a created proposal returns.
type ActionProposalResult struct {
	ID         string         `json:"id"`
	Status     string         `json:"status"`
	ActionType string         `json:"action_type"`
	ProposedBy string         `json:"proposed_by"`
	Rationale  string         `json:"rationale"`
	CreatedAt  string         `json:"created_at"`
	PlanView   ActionPlanView `json:"plan_view"`
}

// ActionProposalInput is one proposal. Proposer is the caller's principal id,
// or actingSystemProposer for a scheduled proposal (which holds no approver
// role).
type ActionProposalInput struct {
	// AssetID names the inventory asset of a cloud type. ResourceID names the
	// managed target (access.stepdown.apply) or the stored credential
	// (access.credential.rotate and .retire) of a host or credential type.
	// Exactly one is set, by the type.
	AssetID    string `json:"asset_id,omitempty"`
	ResourceID string `json:"resource_id,omitempty"`
	ActionType string `json:"action_type"`
	Rationale  string `json:"rationale,omitempty"`
	Proposer   string `json:"-"`
}

type actionTarget struct {
	asset      cryptoinventory.Asset
	source     ActionSourceState
	tenant     string
	resourceID string
	// sourceID is the plan's source: the asset's source for a cloud type, the
	// resource itself for a host or credential type.
	sourceID string
	// host is set for a host or credential type, which has no asset or source.
	host       bool
	suggestion *cryptoinventory.SuggestedAction
}

// resolveTarget finds the asset inside scope, the source that lists it and
// the resource identifier the executor takes. An asset or source of another
// tenant is indistinguishable from an unknown one.
func (d *ActionProposalDeps) resolveTarget(ctx context.Context, scope cryptoinventory.Scope, assetID, actionType string) (actionTarget, *actionProposalError) {
	var t actionTarget
	if !actingTypeAccepted(actionType) {
		return t, apErr(http.StatusBadRequest, "bad_request", "action_type must be one of "+strings.Join(actingTypes18, ", "))
	}
	if hostActingType(actionType) {
		return d.resolveHostTarget(ctx, scope, assetID, actionType)
	}
	assetID = strings.TrimSpace(assetID)
	if assetID == "" || len(assetID) > 200 {
		return t, apErr(http.StatusBadRequest, "bad_request", "asset_id is required")
	}
	asset, err := d.Inventory.Get(ctx, scope, assetID)
	switch {
	case errors.Is(err, cryptoinventory.ErrNotFound):
		return t, apErr(http.StatusNotFound, "not_found", "resource not found")
	case err != nil:
		logging.Warnf("action proposals: inventory read failed: %v", err)
		return t, apUnavailable()
	}
	t.asset, t.tenant, t.sourceID = asset, actionTenant(asset.Tenant), asset.SourceID
	src, err := d.Settings.Source(ctx, t.tenant, asset.SourceID)
	switch {
	case errors.Is(err, ErrActionSourceNotFound):
		return t, apErr(http.StatusNotFound, "not_found", "resource not found")
	case err != nil:
		logging.Warnf("action proposals: source read failed: %v", err)
		return t, apUnavailable()
	}
	t.source = src
	rid, ok := cryptoinventory.ActionResourceID(asset, src.Provider, actionType)
	if !ok {
		return t, apErr(http.StatusUnprocessableEntity, "unsupported_target", "this action does not apply to this resource")
	}
	t.resourceID = rid
	t.suggestion = d.suggestionFor(ctx, asset, src.Provider, actionType)
	return t, nil
}

// findings evaluates one asset against its tenant's policy.
func (d *ActionProposalDeps) findings(ctx context.Context, a cryptoinventory.Asset) []cryptoinventory.Finding {
	settings, err := d.Inventory.Policy(ctx, a.Tenant)
	if err != nil {
		logging.Warnf("action proposals: crypto policy unreadable, defaults apply: %v", err)
		settings = cryptopolicy.DefaultSettings()
	}
	return cryptoinventory.Evaluate(a, cryptoinventory.EvalContext{Now: d.now(), Settings: settings})
}

func (d *ActionProposalDeps) suggestionFor(ctx context.Context, a cryptoinventory.Asset, provider, actionType string) *cryptoinventory.SuggestedAction {
	for _, s := range cryptoinventory.SuggestedActions(a, provider, d.findings(ctx, a)) {
		if s.Type == actionType {
			s := s
			return &s
		}
	}
	return nil
}

// gate answers not_enabled, naming the missing setting, unless acting is
// available for the source (kill switch, tenant, source, write credential).
func (d *ActionProposalDeps) gate(ctx context.Context, t actionTarget, actionType string) *actionProposalError {
	if t.host {
		return d.hostGate(ctx, t, actionType, false)
	}
	av, err := d.Settings.Gate(ctx, t.tenant, t.sourceID)
	switch {
	case errors.Is(err, ErrActionSourceNotFound):
		return apErr(http.StatusNotFound, "not_found", "resource not found")
	case err != nil:
		logging.Warnf("action proposals: gate unreadable: %v", err)
		return apUnavailable()
	case !av.Allowed:
		return apErr(http.StatusConflict, "not_enabled", fmt.Sprintf("not_enabled (%s): missing %s", av.Reason, av.Missing))
	}
	return nil
}

// planWarning reads the blocking warning an executor put in a plan.
func planWarning(p cryptoact.Plan) string {
	if w := p.After["warning"]; w != "" {
		return w
	}
	if len(p.Steps) > 0 {
		return p.Steps[0].Params["warning"]
	}
	return ""
}

// dryRun calls the registered action's read-only Plan and checks that the
// plan is for exactly the resource asked about.
func (d *ActionProposalDeps) dryRun(ctx context.Context, t actionTarget, actionType string) (ActionPlanView, *actionProposalError) {
	var v ActionPlanView
	action, err := d.Registry.Get(actionType)
	if err != nil {
		return v, apErr(http.StatusServiceUnavailable, "action_unavailable", "no executor is registered for this action type")
	}
	plan, err := action.Plan(ctx, cryptoact.PlanRequest{Tenant: t.tenant, SourceID: t.sourceID, ResourceID: t.resourceID})
	if err != nil {
		return v, classifyPlanError(err)
	}
	if err := plan.Validate(); err != nil {
		return v, apErr(http.StatusBadGateway, "plan_invalid", "the dry run produced a plan that failed validation")
	}
	if plan.ActionType != actionType || plan.Resource.SourceID != t.sourceID || plan.Resource.ID != t.resourceID {
		return v, apErr(http.StatusBadGateway, "plan_invalid", "the dry run named a different resource than the one asked about")
	}
	h, err := plan.Hash()
	if err != nil {
		return v, apErr(http.StatusBadGateway, "plan_invalid", "the plan could not be hashed")
	}
	v = ActionPlanView{Plan: plan, PlanHash: h, Warning: planWarning(plan), Suggested: t.suggestion != nil,
		Preview: cryptoact.IsPreview(ctx, action, t.tenant, plan)}
	if t.suggestion != nil {
		v.FindingCode = t.suggestion.FindingCode
	}
	return v, nil
}

// classifyPlanError turns a Plan error into a fixed answer. The error text of
// a provider, a policy callback or a store is never copied into the answer.
func classifyPlanError(err error) *actionProposalError {
	is := func(targets ...error) bool {
		for _, t := range targets {
			if errors.Is(err, t) {
				return true
			}
		}
		return false
	}
	switch {
	case is(actaws.ErrNothingToDo, actgcp.ErrNoChange, actazure.ErrNoChange):
		return apErr(http.StatusConflict, "nothing_to_do", "the resource already has the requested state")
	case is(actaws.ErrIneligible, actaws.ErrKeyUnusable, actgcp.ErrUnsupportedKey, actgcp.ErrDualRegion, actgcp.ErrKeyLocation,
		actgcp.ErrBadName, actazure.ErrUnsupportedPolicy, actazure.ErrBadKeyID, actazure.ErrRotateDue, cryptoact.ErrIrreversible):
		return apErr(http.StatusUnprocessableEntity, "ineligible", "the resource is not eligible for this action")
	case is(stepdown.ErrNothingToDo):
		return apErr(http.StatusConflict, "nothing_to_do", "the host already uses the narrow account")
	case is(stepdown.ErrNotReady, stepdown.ErrPlanSuperseded, stepdown.ErrPlanChanged, stepdown.ErrPlanNotFound, stepdown.ErrPlanIntegrity,
		credversions.ErrPreviousBusy, credversions.ErrNotVerified):
		return apErr(http.StatusConflict, "not_ready", "the host or credential is not ready; check its scan, plan and last rotation")
	case is(stepdown.ErrNotSupported, stepdown.ErrUnsupportedLine, stepdown.ErrChown, stepdown.ErrForeignAccount, stepdown.ErrSharedCred, stepdown.ErrStillInUse,
		credrotate.ErrNotRotatable, credrotate.ErrSharedCredential, credrotate.ErrNoTarget, credrotate.ErrTargetBlocked, credversions.ErrNotRotatable):
		return apErr(http.StatusUnprocessableEntity, "ineligible", "the resource is not eligible for this action")
	case is(stepdown.ErrNotFound, credrotate.ErrNotFound, credversions.ErrNotFound):
		return apErr(http.StatusNotFound, "not_found", "the resource no longer exists")
	case is(stepdown.ErrNotConfigured, credrotate.ErrNotConfigured):
		return apErr(http.StatusServiceUnavailable, "action_unavailable", "this action is not configured on this hub")
	case is(actaws.ErrNotConfigured, actgcp.ErrNoKey):
		return apErr(http.StatusConflict, "not_configured", "the tenant policy does not name the target key for this action")
	case is(actaws.ErrNotFound, actgcp.ErrNotFound, actazure.ErrNotFound):
		return apErr(http.StatusNotFound, "not_found", "the provider no longer lists this resource")
	case is(actaws.ErrAccessDenied, actgcp.ErrAccessDenied, actazure.ErrAccessDenied):
		return apErr(http.StatusBadGateway, "access_denied", "the read credential cannot read what the plan needs")
	case is(actaws.ErrCredentialRejected, actgcp.ErrCredentialRevoked, actazure.ErrCredentialRevoked):
		return apErr(http.StatusBadGateway, "credential_rejected", "the provider rejected the credential")
	case is(actaws.ErrThrottled, actgcp.ErrThrottled, actazure.ErrThrottled):
		return apErr(http.StatusServiceUnavailable, "throttled", "the provider throttled the dry run; retry shortly")
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return apErr(http.StatusGatewayTimeout, "timeout", "the dry run timed out")
	}
	logging.Warnf("action proposals: dry run failed: %T", err) // type only: no provider text in logs
	return apErr(http.StatusBadGateway, "plan_failed", "the dry run could not be completed")
}

// DryRun is the read-only plan for one asset and type: gate, resolve, Plan.
func (d *ActionProposalDeps) DryRun(ctx context.Context, scope cryptoinventory.Scope, assetID, actionType string) (ActionPlanView, actionTarget, *actionProposalError) {
	if !d.ready() {
		return ActionPlanView{}, actionTarget{}, apUnavailable()
	}
	t, e := d.resolveTarget(ctx, scope, assetID, actionType)
	if e != nil {
		return ActionPlanView{}, t, e
	}
	if e := d.gate(ctx, t, actionType); e != nil {
		return ActionPlanView{}, t, e
	}
	v, e := d.dryRun(ctx, t, actionType)
	return v, t, e
}

// Propose runs the dry run and stores a pending action carrying the plan and
// its hash. It refuses when a cap of D-384 is reached.
func (d *ActionProposalDeps) Propose(ctx context.Context, scope cryptoinventory.Scope, in ActionProposalInput) (ActionProposalResult, actionTarget, *actionProposalError) {
	var res ActionProposalResult
	if !d.ready() {
		return res, actionTarget{}, apUnavailable()
	}
	if strings.TrimSpace(in.Proposer) == "" {
		return res, actionTarget{}, apErr(http.StatusForbidden, "forbidden", "a proposal needs a proposer")
	}
	if len(in.Rationale) > actionRationaleMax {
		return res, actionTarget{}, apErr(http.StatusBadRequest, "bad_request", "rationale is over "+strconv.Itoa(actionRationaleMax)+" characters")
	}
	ref, shaped := in.ref()
	if !shaped {
		return res, actionTarget{}, apErr(http.StatusBadRequest, "bad_request", "asset_id names a cloud resource and resource_id a host or credential; send the one the action type takes")
	}
	t, e := d.resolveTarget(ctx, scope, ref, in.ActionType)
	if e != nil {
		return res, t, e
	}
	if e := d.gate(ctx, t, in.ActionType); e != nil {
		return res, t, e
	}
	view, e := d.dryRun(ctx, t, in.ActionType)
	if e != nil {
		return res, t, e
	}
	params, err := BuildActingProposalParams(view.Plan)
	if err == nil {
		err = ValidateActingProposal(d.Registry, in.ActionType, params)
	}
	if err != nil {
		return res, t, apErr(http.StatusBadGateway, "plan_invalid", "the plan failed validation")
	}

	actionProposeMu.Lock()
	defer actionProposeMu.Unlock()
	if e := d.checkCaps(ctx, t, in.ActionType); e != nil {
		return res, t, e
	}
	created, err := d.Pending.Create(ctx, PendingAction{
		ActionType: in.ActionType, Params: params, ProposedBy: in.Proposer, Tenant: t.tenant,
		Rationale: proposalRationale(t.suggestion, in.Rationale),
	})
	if err != nil {
		logging.Warnf("action proposals: create failed: %v", err)
		return res, t, apUnavailable()
	}
	return ActionProposalResult{ID: created.ID, Status: created.Status, ActionType: created.ActionType, ProposedBy: created.ProposedBy,
		Rationale: created.Rationale, CreatedAt: created.CreatedAt, PlanView: view}, t, nil
}

func proposalRationale(s *cryptoinventory.SuggestedAction, note string) string {
	note = strings.TrimSpace(note)
	switch {
	case s != nil && note != "":
		return "Suggested fix for finding " + s.FindingCode + ": " + s.Rationale + " Note: " + note
	case s != nil:
		return "Suggested fix for finding " + s.FindingCode + ": " + s.Rationale
	case note != "":
		return note
	}
	return "Proposed by hand."
}

func capRefusal(cap string, limit int, what string) *actionProposalError {
	return apErr(http.StatusTooManyRequests, "cap_reached", fmt.Sprintf("cap %s reached: %s (limit %d)", cap, what, limit))
}

// checkCaps enforces the blast-radius limits of D-384 for one source, in the
// order: open proposals, runs in the last 24 hours, one per resource. The
// caller holds actionProposeMu.
func (d *ActionProposalDeps) checkCaps(ctx context.Context, t actionTarget, actionType string) *actionProposalError {
	if t.host {
		return d.checkHostCaps(ctx, t, actionType)
	}
	lim, err := LoadActionLimits(ctx, d.Config)
	if err != nil {
		logging.Warnf("action proposals: limits unreadable, defaults apply: %v", err)
	}
	pending, err := d.Pending.List(ctx, "pending")
	if err != nil {
		logging.Warnf("action proposals: pending list failed: %v", err)
		return apUnavailable()
	}
	open, sameResource := 0, false
	for _, p := range pending {
		if !isActingActionType(p.ActionType) || actionTenant(p.Tenant) != t.tenant {
			continue
		}
		ap, perr := parseActingParams(p.Params)
		if perr != nil || ap.Plan.Resource.SourceID != t.sourceID {
			continue
		}
		open++
		if ap.Plan.Resource.ID == t.resourceID {
			sameResource = true
		}
	}
	if open >= lim.MaxOpenPerSource {
		return capRefusal(capOpenPerSource, lim.MaxOpenPerSource, "this source has too many open proposals; approve or reject some first")
	}
	runs, busy, err := d.Settings.runCounts(ctx, t.tenant, t.sourceID, t.resourceID, d.now().Add(-24*time.Hour))
	if err != nil {
		logging.Warnf("action proposals: run count failed: %v", err)
		return apUnavailable()
	}
	if runs >= lim.MaxRunsPerDay {
		return capRefusal(capRunsPerDay, lim.MaxRunsPerDay, "this source has had too many runs in the last 24 hours")
	}
	if sameResource || busy {
		return capRefusal(capOnePerRes, 1, "this resource already has an open proposal or an active run")
	}
	return nil
}

// runCounts reads, for one source of one tenant, the runs created since the
// cutoff and whether an active run exists on the resource. The tenant clause
// matches the default tenant stored either way.
func (s *ActionSettingsStore) runCounts(ctx context.Context, tenant, sourceID, resourceID string, since time.Time) (runs int, busy bool, err error) {
	t := actionTenant(tenant)
	if err = s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM action_runs WHERE `+actionTenantClause+` AND source_id = ? AND created_at >= ?`),
		t, t, sourceID, since.UTC().Format(cryptoact.TimeFormat)).Scan(&runs); err != nil {
		return 0, false, err
	}
	var active int
	err = s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM action_runs WHERE `+actionTenantClause+` AND source_id = ? AND resource_id = ?
		AND state IN ('approved', 'running', 'verifying', 'rolling_back')`), t, t, sourceID, resourceID).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	return runs, active > 0, err
}

// ---- HTTP ----

// RegisterActionProposalRoutes mounts the four exact routes of W46-04. It
// does nothing when d is nil, so a hub without the engine serves 404.
func RegisterActionProposalRoutes(mux *http.ServeMux, d *ActionProposalDeps) {
	if d == nil {
		return
	}
	mux.HandleFunc("/api/v1/actions/suggestions", d.handleSuggestions)
	mux.HandleFunc("/api/v1/actions/dry-run", d.handleDryRun)
	mux.HandleFunc("/api/v1/actions/proposals", d.handleProposals)
	mux.HandleFunc("/api/v1/actions/test-write-access", d.handleTestWriteAccess)
}

const resActionTarget = "crypto_asset"

// authenticate answers 401 and 403 itself. A proposer needs the propose
// decision of the write gate (any role with a write permission, the MCP agent
// and admins; never a viewer); testing write access needs key.manage.
func (d *ActionProposalDeps) authenticate(w http.ResponseWriter, r *http.Request, action, id string, keyManage bool) (AuthPrincipal, bool) {
	if d.Auth == nil {
		writeServiceUnavailable(w, "action proposals are unavailable")
		return AuthPrincipal{}, false
	}
	pd, err := d.Auth.AuthenticatePrincipalDetails(r, d.now())
	if err != nil {
		emitAuditEvent(r, d.Audit, "", action, resActionTarget, id, AuditOutcomeDenied)
		writeUnauthorized(w)
		return AuthPrincipal{}, false
	}
	perms, admin := principalPermissions(pd, d.Roles)
	var ok bool
	if keyManage {
		ok = admin || perms["key.manage"]
	} else {
		ok, _ = writeDecision(pd, d.Roles, "/api/v1/pending-actions")
	}
	if !ok {
		emitAuditEvent(r, d.Audit, pd.ID, action, resActionTarget, id, AuditOutcomeDenied)
		if keyManage {
			writeForbidden(w, "key.manage permission required")
		} else {
			writeForbidden(w, "your role cannot propose an action")
		}
		return pd, false
	}
	return pd, true
}

func (d *ActionProposalDeps) decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, actionProposalBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if !rejectOversizeBody(w, err) {
			writeBadRequest(w, "invalid JSON")
		}
		return false
	}
	return true
}

func writeActionProposalError(w http.ResponseWriter, e *actionProposalError) {
	writeErrorEnvelope(w, e.Status, e.Code, e.Message)
}

// auditDetail is identifiers and states only, never plan values beyond the
// hash.
func auditDetail(kv ...string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	b, _ := json.Marshal(m)
	return string(b)
}

func (d *ActionProposalDeps) handleSuggestions(w http.ResponseWriter, r *http.Request) {
	const action = "crypto_action.suggest"
	id := strings.TrimSpace(r.URL.Query().Get("asset_id"))
	pd, ok := d.authenticateRead(w, r, action, id)
	if !ok {
		return
	}
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	if !d.ready() {
		writeServiceUnavailable(w, "action proposals are unavailable")
		return
	}
	if id == "" || len(id) > 200 {
		writeBadRequest(w, "asset_id is required")
		return
	}
	asset, err := d.Inventory.Get(r.Context(), cryptoScope(pd), id)
	if err != nil {
		if errors.Is(err, cryptoinventory.ErrNotFound) {
			emitAuditEvent(r, d.Audit, pd.ID, action, resActionTarget, id, AuditOutcomeFailure)
			writeNotFound(w, "resource not found")
			return
		}
		emitAuditEvent(r, d.Audit, pd.ID, action, resActionTarget, id, AuditOutcomeFailure)
		writeServiceUnavailable(w, "action proposals are unavailable")
		return
	}
	src, err := d.Settings.Source(r.Context(), actionTenant(asset.Tenant), asset.SourceID)
	if err != nil {
		emitAuditEvent(r, d.Audit, pd.ID, action, resActionTarget, id, AuditOutcomeFailure)
		if errors.Is(err, ErrActionSourceNotFound) {
			writeNotFound(w, "resource not found")
		} else {
			writeServiceUnavailable(w, "action proposals are unavailable")
		}
		return
	}
	out := cryptoinventory.SuggestedActions(asset, src.Provider, d.findings(r.Context(), asset))
	if out == nil {
		out = []cryptoinventory.SuggestedAction{}
	}
	emitAuditEvent(r, d.Audit, pd.ID, action, resActionTarget, id, AuditOutcomeSuccess)
	writeJSONData(w, out)
}

// authenticateRead lets whoever may propose, or read the key inventory, see
// suggestions.
func (d *ActionProposalDeps) authenticateRead(w http.ResponseWriter, r *http.Request, action, id string) (AuthPrincipal, bool) {
	if d.Auth == nil {
		writeServiceUnavailable(w, "action proposals are unavailable")
		return AuthPrincipal{}, false
	}
	pd, err := d.Auth.AuthenticatePrincipalDetails(r, d.now())
	if err != nil {
		emitAuditEvent(r, d.Audit, "", action, resActionTarget, id, AuditOutcomeDenied)
		writeUnauthorized(w)
		return AuthPrincipal{}, false
	}
	perms, admin := principalPermissions(pd, d.Roles)
	propose, _ := writeDecision(pd, d.Roles, "/api/v1/pending-actions")
	if !(propose || admin || perms["key.manage"] || perms["report.read"]) {
		emitAuditEvent(r, d.Audit, pd.ID, action, resActionTarget, id, AuditOutcomeDenied)
		writeForbidden(w, "key.manage or report.read permission required")
		return pd, false
	}
	return pd, true
}

func (d *ActionProposalDeps) handleDryRun(w http.ResponseWriter, r *http.Request) {
	const action = "crypto_action.dry_run"
	pd, ok := d.authenticate(w, r, action, "", false)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	var in ActionProposalInput
	if !d.decode(w, r, &in) {
		emitAuditEvent(r, d.Audit, pd.ID, action, resActionTarget, "", AuditOutcomeFailure)
		return
	}
	ref, shaped := in.ref()
	if !shaped {
		emitAuditEventDetail(r, d.Audit, pd.ID, action, resActionTarget, auditSafeRef(ref), AuditOutcomeFailure, auditDetail("action_type", in.ActionType, "reason", "bad_request"))
		writeBadRequest(w, "asset_id names a cloud resource and resource_id a host or credential; send the one the action type takes")
		return
	}
	view, t, e := d.DryRun(r.Context(), cryptoScope(pd), ref, in.ActionType)
	if e != nil {
		emitAuditEventDetail(r, d.Audit, pd.ID, action, resActionTarget, auditSafeRef(ref), AuditOutcomeFailure, auditDetail("action_type", in.ActionType, "reason", e.Code))
		writeActionProposalError(w, e)
		return
	}
	emitAuditEventDetail(r, d.Audit, pd.ID, action, resActionTarget, t.auditID(), AuditOutcomeSuccess,
		auditDetail("action_type", in.ActionType, "source_id", t.sourceID, "resource_id", t.resourceID, "plan_hash", view.PlanHash))
	writeJSONData(w, view)
}

func (d *ActionProposalDeps) handleProposals(w http.ResponseWriter, r *http.Request) {
	const action = "action.propose"
	pd, ok := d.authenticate(w, r, action, "", false)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	var in ActionProposalInput
	if !d.decode(w, r, &in) {
		emitAuditEvent(r, d.Audit, pd.ID, action, "pending-action", "", AuditOutcomeFailure)
		return
	}
	in.Proposer = pd.ID
	res, t, e := d.Propose(r.Context(), cryptoScope(pd), in)
	if e != nil {
		outcome := AuditOutcomeFailure
		if e.Status == http.StatusConflict && e.Code == "not_enabled" || e.Status == http.StatusTooManyRequests {
			outcome = AuditOutcomeDenied
		}
		ref, _ := in.ref()
		key := "asset_id"
		if hostActingType(in.ActionType) {
			key = "resource_id"
		}
		emitAuditEventDetail(r, d.Audit, pd.ID, action, "pending-action", "", outcome,
			auditDetail("action_type", in.ActionType, key, auditSafeRef(ref), "reason", e.Code))
		writeActionProposalError(w, e)
		return
	}
	emitAuditEventDetail(r, d.Audit, pd.ID, action, "pending-action", res.ID, AuditOutcomeSuccess,
		auditDetail("action_type", in.ActionType, "source_id", t.sourceID, "resource_id", t.resourceID, "plan_hash", res.PlanView.PlanHash))
	w.WriteHeader(http.StatusCreated)
	writeJSONData(w, res)
}

type testWriteAccessRequest struct {
	SourceID string `json:"source_id"`
}

func (d *ActionProposalDeps) handleTestWriteAccess(w http.ResponseWriter, r *http.Request) {
	const action = "crypto_source.test_write_access"
	pd, ok := d.authenticate(w, r, action, "", true)
	if !ok {
		return
	}
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	var in testWriteAccessRequest
	if !d.decode(w, r, &in) {
		emitAuditEvent(r, d.Audit, pd.ID, action, "crypto_source", "", AuditOutcomeFailure)
		return
	}
	id := strings.TrimSpace(in.SourceID)
	if id == "" || len(id) > 200 {
		emitAuditEvent(r, d.Audit, pd.ID, action, "crypto_source", "", AuditOutcomeFailure)
		writeBadRequest(w, "source_id is required")
		return
	}
	if d.Creds == nil {
		writeServiceUnavailable(w, "action proposals are unavailable")
		return
	}
	res, err := d.Creds.TestWriteAccess(r.Context(), d.Probe, actionTenant(pd.Tenant), id)
	switch {
	case errors.Is(err, ErrActionSourceNotFound):
		emitAuditEvent(r, d.Audit, pd.ID, action, "crypto_source", id, AuditOutcomeFailure)
		writeNotFound(w, "source not found")
		return
	case errors.Is(err, ErrWriteCredentialSameAsRead), errors.Is(err, ErrWriteCredentialUnknown):
		emitAuditEvent(r, d.Audit, pd.ID, action, "crypto_source", id, AuditOutcomeFailure)
		writeConflict(w, "the source's write credential is not valid; attach another")
		return
	case err != nil:
		logging.Warnf("action proposals: test write access failed: %T", err)
		emitAuditEvent(r, d.Audit, pd.ID, action, "crypto_source", id, AuditOutcomeFailure)
		writeServiceUnavailable(w, "action proposals are unavailable")
		return
	}
	emitAuditEventDetail(r, d.Audit, pd.ID, action, "crypto_source", id, AuditOutcomeSuccess, auditDetail("state", string(res.State)))
	writeJSONData(w, res)
}
