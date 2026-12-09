// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/logging"
)

// W46-05 (D-381, D-382): the acting action types of 1.8 ride the existing
// approval queue. A proposal stores a frozen plan and its hash in the
// pending action's params; the approve call must carry the hash the approver
// saw; the executor creates the run through the cryptoact engine and never
// holds a write credential itself. This file owns the rules; the handler
// hooks that call it are listed in the W46-05 report.

// The 1.8 acting types. crypto.key.rotate_now is not here: it has no undo
// (D-389). The 1.9 types are in action_host_gate.go.
const (
	ActionKeyEnableRotation    = "crypto.key.enable_rotation"
	ActionDefaultEncryptionSet = "crypto.default_encryption.set"

	// actingSystemProposer is the principal of Kryptkeeper's own proposals. It
	// has no approver role, so any human approver may approve its proposals.
	actingSystemProposer = "kryptkeeper-system"

	actingProposalTTLEnv     = "ACTION_PROPOSAL_TTL_HOURS"
	defaultActingProposalTTL = 24 * time.Hour
)

// actingTypes18 is the whole list of acting types this hub accepts: the two
// 1.8 cloud types and the three 1.9 host and credential types (W47). The name
// is kept for the callers and tests of 1.8.
var actingTypes18 = []string{ActionKeyEnableRotation, ActionDefaultEncryptionSet,
	ActionStepdownApply, ActionCredentialRotate, ActionCredentialRetire}

// actingTypeAccepted reports whether t is an acting type this release
// executes. validActionType should return true for it.
func actingTypeAccepted(t string) bool {
	for _, a := range actingTypes18 {
		if a == t {
			return true
		}
	}
	return false
}

// isActingActionType is the broad test used by every refusal: any crypto.* or
// access.* type is acting, accepted or not, so an unlisted or future type can
// never slip past the break-glass and MCP refusals.
func isActingActionType(t string) bool {
	return strings.HasPrefix(t, "crypto.") || strings.HasPrefix(t, "access.")
}

// actingProposalTTL is how long an acting proposal stays approvable:
// ACTION_PROPOSAL_TTL_HOURS, default 24 hours. A bad value is the default.
func actingProposalTTL() time.Duration {
	raw := strings.TrimSpace(os.Getenv(actingProposalTTLEnv))
	if raw == "" {
		return defaultActingProposalTTL
	}
	h, err := strconv.ParseFloat(raw, 64)
	if err != nil || h <= 0 || h > 24*365 {
		logging.Infof("acting proposals: invalid %s=%q, using %s", actingProposalTTLEnv, raw, defaultActingProposalTTL)
		return defaultActingProposalTTL
	}
	return time.Duration(h * float64(time.Hour))
}

// actingTTLFor is the expiry for one pending action: the acting TTL (never
// longer than the global one) for acting types, the global TTL otherwise.
// ApprovalExpiryJob.RunOnce should use it in place of its single cutoff.
func actingTTLFor(actionType string, global time.Duration) time.Duration {
	if !isActingActionType(actionType) {
		return global
	}
	if t := actingProposalTTL(); global <= 0 || t < global {
		return t
	}
	return global
}

// breakGlassActingRefusal is the break-glass override's answer for an acting
// type: "" for every other type, else the 403 message. The override calls it
// before it claims the row.
func breakGlassActingRefusal(actionType string) string {
	if !isActingActionType(actionType) && actionType != ActionEnable {
		return ""
	}
	return "break-glass cannot approve an action that changes a cloud or host resource; use the normal approval flow"
}

// ValidateActingQuorumPolicyFromEnv is the start-up check for per-class
// overrides of acting types in APPROVAL_QUORUM_POLICY. The general check
// already refuses a malformed entry; this one refuses a crypto.* or access.*
// class that no 1.8 type uses (a typo would silently leave the real type at
// the one-approver default).
func ValidateActingQuorumPolicyFromEnv() error {
	raw := strings.TrimSpace(os.Getenv(approvalQuorumPolicyEnv))
	if raw == "" {
		return nil
	}
	policy, err := parseQuorumPolicy(raw)
	if err != nil {
		return fmt.Errorf("%s is invalid: %w", approvalQuorumPolicyEnv, err)
	}
	var bad []string
	for class := range policy {
		if isActingActionType(class) && !actingTypeAccepted(class) {
			bad = append(bad, class)
		}
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return fmt.Errorf("%s names acting types this release does not have: %s (known: %s)",
			approvalQuorumPolicyEnv, strings.Join(bad, ", "), strings.Join(actingTypes18, ", "))
	}
	return nil
}

// Errors of the approval rules. Messages never echo plan values.
var (
	errActingParams       = errors.New("acting proposal params are invalid")
	errActingHashRequired = errors.New("approve must carry the plan hash the approver saw")
	errActingPlanChanged  = errors.New("the plan changed since it was proposed or differs from the hash you approved")
	errActingPlanStale    = errors.New("the plan is older than its freshness window; propose a new dry run")
	errActingExpired      = errors.New("the proposal expired before it was approved")
	errActingApproverRole = errors.New("your role cannot approve an action that changes a resource")
	// errActingNotEnabled and errActingCapReached are the executor's own
	// refusals at approve time (design rules 6 and 7). They carry the setting
	// that is missing or the cap that is reached, never a plan value.
	errActingNotEnabled = errors.New("acting is not enabled for this source")
	errActingCapReached = errors.New("the source reached its daily run cap")
)

// actingParams is the params document of an acting proposal.
type actingParams struct {
	Plan     cryptoact.Plan `json:"plan"`
	PlanHash string         `json:"plan_hash"`
}

// BuildActingProposalParams returns the params for a proposal of plan: the
// plan itself and its hash. The plan is validated first.
func BuildActingProposalParams(plan cryptoact.Plan) (json.RawMessage, error) {
	if err := plan.Validate(); err != nil {
		return nil, err
	}
	h, err := plan.Hash()
	if err != nil {
		return nil, err
	}
	return json.Marshal(actingParams{Plan: plan, PlanHash: h})
}

func parseActingParams(raw json.RawMessage) (actingParams, error) {
	var p actingParams
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		return actingParams{}, errActingParams
	}
	return p, nil
}

// ValidateActingProposal checks a proposal at create time: an accepted type,
// a registered action, a plan that passes the engine's validation and names
// that type, and a stored hash equal to the hash the server computes.
func ValidateActingProposal(reg *cryptoact.Registry, actionType string, params json.RawMessage) error {
	if !actingTypeAccepted(actionType) {
		return fmt.Errorf("%w: %s is not an acting type of this release", errActingParams, actionType)
	}
	if reg == nil {
		return errActingParams
	}
	if _, err := reg.Get(actionType); err != nil {
		return err
	}
	p, err := parseActingParams(params)
	if err != nil {
		return err
	}
	if err := p.Plan.Validate(); err != nil {
		return err
	}
	if p.Plan.ActionType != actionType {
		return fmt.Errorf("%w: plan is for another action type", errActingParams)
	}
	h, err := p.Plan.Hash()
	if err != nil || h != p.PlanHash {
		return errActingPlanChanged
	}
	return nil
}

// checkActingPlan is the binding of an approval to one plan. It refuses when
// no hash was presented, when the stored plan no longer hashes to the stored
// hash, when the presented hash is not the stored one, when the action type
// and the plan disagree, when the proposal expired and when the plan is
// older than its freshness window.
func checkActingPlan(action PendingAction, presentedHash string, now time.Time, freshness time.Duration) (cryptoact.Plan, error) {
	if strings.TrimSpace(presentedHash) == "" {
		return cryptoact.Plan{}, errActingHashRequired
	}
	p, err := parseActingParams(action.Params)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	if created, perr := time.Parse(time.RFC3339, action.CreatedAt); perr != nil || now.Sub(created) > actingProposalTTL() {
		return cryptoact.Plan{}, errActingExpired
	}
	computed, err := p.Plan.Hash()
	if err != nil || computed != p.PlanHash || p.PlanHash != presentedHash || p.Plan.ActionType != action.ActionType {
		return cryptoact.Plan{}, errActingPlanChanged
	}
	planned, perr := time.Parse(cryptoact.TimeFormat, p.Plan.PlannedAt)
	if perr != nil || now.Sub(planned) > freshness {
		return cryptoact.Plan{}, errActingPlanStale
	}
	return p.Plan, nil
}

type approvedHashKey struct{}

// withApprovedPlanHash carries the hash the approver presented to the
// executor. An executor refuses a context without one, so no path that does
// not present a hash (the break-glass override, a replay) can run an acting
// action.
func withApprovedPlanHash(ctx context.Context, hash string) context.Context {
	return context.WithValue(ctx, approvedHashKey{}, hash)
}

func approvedPlanHash(ctx context.Context) string {
	h, _ := ctx.Value(approvedHashKey{}).(string)
	return h
}

// actingRefusal is a refusal the approve handler answers before it records
// an approval or claims the row.
type actingRefusal struct {
	Status  int
	Code    string
	Message string
}

const msgActingNoSecondApprover = "this tenant has no other approver: the proposer cannot approve their own proposal and no second person with an approver role exists here; add an approver, or have another approver propose it"

// otherApprovers counts active users who may approve in tenant, other than
// the proposer's humans and the bootstrap identity. ok is false when the
// directory cannot be read, which callers treat as "unknown".
func otherApprovers(ctx context.Context, auth *Authenticator, users UserProvider, roles *CustomRoleStore, proposedBy, tenant string) (n int, ok bool) {
	if users == nil {
		return 0, false
	}
	all, err := users.ListUsers(ctx)
	if err != nil {
		return 0, false
	}
	excluded := auth.humansBehind(proposedBy)
	excluded[bootstrapHuman] = true
	for _, u := range all {
		if u.Status != "active" || excluded[u.ID] {
			continue
		}
		if multiTenancyEnabled() && userTenant(u) != tenant {
			continue
		}
		if canApproveActions(u.Role) || roleHoldsPermission(roles, u.Role, "action.approve") {
			n++
		}
	}
	return n, true
}

// checkActingApproval is the approve handler's pre-check for an acting type:
// nil for every other type. It runs before the quorum vote and the row claim,
// so a refusal leaves the proposal pending. Identity refusals come first (403)
// and plan refusals after (409).
func checkActingApproval(ctx context.Context, auth *Authenticator, users UserProvider, roles *CustomRoleStore, action PendingAction, pd AuthPrincipal, presentedHash string, now time.Time) *actingRefusal {
	if !isActingActionType(action.ActionType) {
		return nil
	}
	if !actingTypeAccepted(action.ActionType) {
		return &actingRefusal{409, "unsupported_action", "this release does not execute " + action.ActionType}
	}
	if !canApproveActions(pd.Role) {
		return &actingRefusal{403, "approver_role", errActingApproverRole.Error()}
	}
	tenant := action.Tenant
	if tenant == "" {
		tenant = DefaultTenant
	}
	if auth.sameHuman(pd, action.ProposedBy) {
		if n, ok := otherApprovers(ctx, auth, users, roles, action.ProposedBy, tenant); ok && n == 0 {
			return &actingRefusal{403, "no_second_approver", msgActingNoSecondApprover}
		}
		return &actingRefusal{403, "self_approval", msgSelfApproval}
	}
	_, err := checkActingPlan(action, presentedHash, now, cryptoact.DefaultFreshness)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, errActingHashRequired), errors.Is(err, errActingParams):
		return &actingRefusal{400, "plan_hash_required", err.Error()}
	case errors.Is(err, errActingExpired):
		return &actingRefusal{409, "proposal_expired", err.Error()}
	case errors.Is(err, errActingPlanStale):
		return &actingRefusal{409, "plan_stale", err.Error()}
	default:
		return &actingRefusal{409, "plan_changed", err.Error()}
	}
}

// ActingQueue executes approved acting proposals by creating and starting a
// run in the cryptoact engine. The worker that steps the run is W46-10.
type ActingQueue struct {
	Registry *cryptoact.Registry
	Runs     *cryptoact.Store
	// Settings, when set, makes the executor re-check at approve time what
	// propose checked (design rules 6 and 7, W46-14): the kill switch, the
	// tenant and source switches and the write credential through its Gate,
	// and the daily run cap of the source. The hub's wiring always sets it;
	// the kill switch environment variable is checked even when it is nil.
	Settings *ActionSettingsStore
	// Hosts is the approve-time gate of the 1.9 host and credential types. A
	// queue without it refuses them: they have no crypto source to gate on.
	Hosts *HostGate
	// Config supplies the D-384 limits; nil means the defaults.
	Config ConfigStore
	// Freshness must equal the Runs store's window (default one hour).
	Freshness time.Duration
	Now       func() time.Time // test seam
}

func (q *ActingQueue) now() time.Time {
	if q.Now != nil {
		return q.Now()
	}
	return time.Now()
}

func (q *ActingQueue) freshness() time.Duration {
	if q.Freshness > 0 {
		return q.Freshness
	}
	return cryptoact.DefaultFreshness
}

// Executor is the ActionExecutor of one acting type. It repeats every check
// the handler pre-check made, so an executor reached by any other path still
// refuses: no hash in the context, a role that cannot approve, a changed or
// stale plan, an expired proposal.
func (q *ActingQueue) Executor(actionType string) ActionExecutor {
	return func(ctx context.Context, action PendingAction, approver AuthPrincipal) (json.RawMessage, error) {
		if !actingTypeAccepted(actionType) || action.ActionType != actionType {
			return nil, errActingParams
		}
		if !canApproveActions(approver.Role) {
			return nil, errActingApproverRole
		}
		hash := approvedPlanHash(ctx)
		now := q.now()
		plan, err := checkActingPlan(action, hash, now, q.freshness())
		if err != nil {
			return nil, err
		}
		if q.Registry == nil || q.Runs == nil {
			return nil, errors.New("action engine is not configured")
		}
		if _, err := q.Registry.Get(actionType); err != nil {
			return nil, err
		}
		tenant := action.Tenant
		if tenant == "" {
			tenant = DefaultTenant
		}
		// One approval at a time per hub through the cap check and the insert,
		// so racing approvals of different proposals cannot all pass the cap.
		actingRunMu.Lock()
		defer actingRunMu.Unlock()
		if err := q.checkPlanGate(ctx, tenant, plan, now); err != nil {
			return nil, err
		}
		run, err := q.Runs.Create(ctx, cryptoact.CreateInput{Tenant: tenant, Plan: plan, ApprovalID: action.ID}, now)
		if err != nil {
			return nil, err
		}
		if err := q.Runs.Start(ctx, tenant, run.ID, hash, now); err != nil {
			return nil, err
		}
		return json.Marshal(map[string]string{"run_id": run.ID, "plan_hash": hash, "state": string(cryptoact.StateRunning)})
	}
}

// actingRunMu serialises the daily-cap check and the run insert inside this
// hub. Two hubs sharing a database are still held to one active run per
// resource by the unique index of migration 000407.
var actingRunMu sync.Mutex

// checkPlanGate picks the gate by the plan's type: the host and credential
// types go through HostGate (no source, no write credential), the cloud types
// through the source gate.
func (q *ActingQueue) checkPlanGate(ctx context.Context, tenant string, plan cryptoact.Plan, now time.Time) error {
	if hostActingType(plan.ActionType) {
		if q.Hosts == nil {
			return errHostNotAvailable
		}
		return q.Hosts.Check(ctx, tenant, plan, now, true)
	}
	return q.checkApproveGate(ctx, tenant, plan.Resource.SourceID, now)
}

// checkApproveGate is rules 6 and 7 at approve time. The kill switch needs no
// store. With Settings set it also asks the gate (tenant, source and write
// credential) and counts the source's runs of the last 24 hours against the
// daily cap. A store error refuses: acting fails closed.
func (q *ActingQueue) checkApproveGate(ctx context.Context, tenant, sourceID string, now time.Time) error {
	if ActionsKilled() {
		return fmt.Errorf("%w: %s", errActingNotEnabled, ActionKillSwitch)
	}
	if q.Settings == nil {
		return nil
	}
	av, err := q.Settings.Gate(ctx, tenant, sourceID)
	if err != nil {
		logging.Warnf("acting approval: gate unreadable: %v", err)
		return fmt.Errorf("%w: gate unreadable", errActingNotEnabled)
	}
	if !av.Allowed {
		return fmt.Errorf("%w: %s", errActingNotEnabled, av.Reason)
	}
	lim, err := LoadActionLimits(ctx, q.Config)
	if err != nil {
		logging.Warnf("acting approval: limits unreadable, defaults apply: %v", err)
	}
	runs, _, err := q.Settings.runCounts(ctx, tenant, sourceID, "", now.Add(-24*time.Hour))
	if err != nil {
		logging.Warnf("acting approval: run count failed: %v", err)
		return fmt.Errorf("%w: run count unreadable", errActingCapReached)
	}
	if runs >= lim.MaxRunsPerDay {
		return fmt.Errorf("%w (limit %d)", errActingCapReached, lim.MaxRunsPerDay)
	}
	return nil
}

// ServerOptions registers the acting types with the queue through
// WithActionExecutor. Only types in actingTypes18 are registered, whatever
// else the registry holds; a type with no executor in the registry (step-down
// absent without a credential store) answers an error at approve time.
func (q *ActingQueue) ServerOptions() []ServerOption {
	opts := make([]ServerOption, 0, len(actingTypes18)+1)
	opts = append(opts, func(c *ServerConfig) { c.actingRegistry = q.Registry })
	for _, t := range actingTypes18 {
		opts = append(opts, WithActionExecutor(t, q.Executor(t)))
	}
	return opts
}
