// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"kryptkeeper/internal/logging"
)

// W46 integration: the admin API for the acting settings (D-379, D-380).
//
//	GET   /api/v1/actions/settings                       tenant switch, kill switch, sources, limits
//	PUT   /api/v1/actions/settings                       change the tenant switch (PATCH is the same call)
//	GET   /api/v1/actions/sources/{id}                   one source's acting state
//	PUT   /api/v1/actions/sources/{id}                   source switch, default-encryption key, rotation period
//	PUT   /api/v1/actions/sources/{id}/write-credential  attach a stored credential by reference
//	DELETE /api/v1/actions/sources/{id}/write-credential detach it (also turns the source off)
//
// Turning a tenant ON never happens in the request: it files a pending action
// of type actions.enable (D-379: the first thing the queue approves). A second
// person approves it through the normal queue (no self-approval, approver
// role, quorum policy such as APPROVAL_QUORUM_POLICY=actions.enable=2/3); the
// executor registered by ActionSettingsAPI.ServerOption then flips the switch
// with that approval's id. Turning a tenant OFF, switching a source off and
// detaching a credential are immediate. While the kill switch is set, nothing
// can be switched on or attached. No route returns or accepts a secret value:
// a write credential is only ever a reference (the id of a stored credential).

// ActionEnable is the pending-action type that turns a tenant's acting on. It
// is deliberately not an acting type (not crypto.* or access.*) and not in
// validActionType, so POST /pending-actions cannot create it; only the
// settings route can. Break-glass refuses it (breakGlassActingRefusal).
const ActionEnable = "actions.enable"

const (
	configKeyActionTargets = "actions.source_targets"
	actionSettingsBodyMax  = 8 << 10
	actionSettingsResource = "action_settings"
	actionSourceResource   = "crypto_source"
)

var actionTargetsDef = configKeyDef{Key: configKeyActionTargets, EnvVar: "KRYPTKEEPER_ACTIONS_SOURCE_TARGETS", Category: configCategoryActions}

// ---- per-source targets (default-encryption key, rotation period) ----

// ActionTargets are a source's settings that a PlanRequest cannot carry: the
// customer-managed key a bucket should default to and the rotation period to
// set. KeyRef is an AWS KMS key or alias ARN, or a Cloud KMS key resource
// name; "" means unset (crypto.default_encryption.set then refuses to plan).
// RotationPeriodDays 0 means unset (the provider executor's own default).
type ActionTargets struct {
	KeyRef             string `json:"default_key_ref,omitempty"`
	RotationPeriodDays int    `json:"rotation_period_days,omitempty"`
}

type storedActionTarget struct {
	KeyRef             string `json:"key_ref,omitempty"`
	RotationPeriodDays int    `json:"rotation_period_days,omitempty"`
}

// ActionTargetStore keeps ActionTargets for every source in one config key
// (actions.source_targets, a JSON object by source id). The config store caps a
// value at 8 KiB, which holds roughly fifty configured sources; a source with
// nothing configured takes no space. Reads go through the settings store so a
// source of another tenant reads as not found.
type ActionTargetStore struct {
	Config   ConfigStore
	Settings *ActionSettingsStore
	mu       sync.Mutex
}

var (
	// ErrActionTargetsUnavailable: no config store, or the stored map is full.
	ErrActionTargetsUnavailable = errors.New("action targets cannot be stored")
	// ErrActionTargetInvalid: the key reference or period is not valid for the provider.
	ErrActionTargetInvalid = errors.New("invalid action target")
)

var (
	awsKMSKeyRefRE = regexp.MustCompile(`^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:(key|alias)/[A-Za-z0-9/_+=,.@-]{1,256}$`)
	gcpKMSKeyRefRE = regexp.MustCompile(`^projects/[A-Za-z0-9._~:-]+/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+$`)
)

// validateActionTargets checks a value for a provider. An empty KeyRef or a
// zero period is "unset" and always valid.
func validateActionTargets(provider string, t ActionTargets) error {
	if t.KeyRef != "" {
		var ok bool
		switch provider {
		case "aws":
			ok = awsKMSKeyRefRE.MatchString(t.KeyRef)
		case "gcp":
			ok = gcpKMSKeyRefRE.MatchString(t.KeyRef)
		}
		if !ok {
			return ErrActionTargetInvalid
		}
	}
	if t.RotationPeriodDays != 0 {
		lo, hi := 1, 3650
		if provider == "aws" {
			lo, hi = 90, 2560 // the range KMS accepts
		}
		if t.RotationPeriodDays < lo || t.RotationPeriodDays > hi {
			return ErrActionTargetInvalid
		}
	}
	return nil
}

func (s *ActionTargetStore) readAll(ctx context.Context) (map[string]storedActionTarget, error) {
	raw, err := codeScanSetting(ctx, s.Config, actionTargetsDef)
	if err != nil {
		return nil, err
	}
	m := map[string]storedActionTarget{}
	if raw == "" {
		return m, nil
	}
	if json.Unmarshal([]byte(raw), &m) != nil {
		return map[string]storedActionTarget{}, nil // a bad stored value reads as nothing configured
	}
	return m, nil
}

// Load returns a source's targets for the tenant. A source of another tenant
// is ErrActionSourceNotFound. A stored value that no longer fits the provider
// reads as unset, never as something wider.
func (s *ActionTargetStore) Load(ctx context.Context, tenant, sourceID string) (ActionTargets, error) {
	st, err := s.Settings.Source(ctx, tenant, sourceID)
	if err != nil {
		return ActionTargets{}, err
	}
	m, err := s.readAll(ctx)
	if err != nil {
		return ActionTargets{}, err
	}
	e := m[sourceID]
	t := ActionTargets{KeyRef: e.KeyRef, RotationPeriodDays: e.RotationPeriodDays}
	if validateActionTargets(st.Provider, t) != nil {
		return ActionTargets{}, nil
	}
	return t, nil
}

// Set replaces a source's targets (both fields; zero values clear them).
func (s *ActionTargetStore) Set(ctx context.Context, tenant, sourceID string, t ActionTargets, by string) error {
	st, err := s.Settings.Source(ctx, tenant, sourceID)
	if err != nil {
		return err
	}
	t.KeyRef = strings.TrimSpace(t.KeyRef)
	if err := validateActionTargets(st.Provider, t); err != nil {
		return err
	}
	if s.Config == nil {
		return ErrActionTargetsUnavailable
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	m, err := s.readAll(ctx)
	if err != nil {
		return err
	}
	if t == (ActionTargets{}) {
		delete(m, sourceID)
	} else {
		m[sourceID] = storedActionTarget{KeyRef: t.KeyRef, RotationPeriodDays: t.RotationPeriodDays}
	}
	b, _ := json.Marshal(m)
	if len(b) > configValueMaxLen {
		return ErrActionTargetsUnavailable
	}
	if err := s.Config.Set(ctx, configKeyActionTargets, string(b), by); err != nil {
		return ErrActionTargetsUnavailable
	}
	return nil
}

// LoadActionTargets is the seam the provider factories in cmd call to build
// the AWS Policy (DefaultKeyARN, RotationPeriodDays) and the Google
// BucketOptions.KeyFor. It returns zero targets, with no error, when no store
// is configured.
func (c *ActionCredentials) LoadActionTargets(ctx context.Context, tenant, sourceID string) (ActionTargets, error) {
	if c == nil || c.Targets == nil {
		return ActionTargets{}, nil
	}
	return c.Targets.Load(ctx, tenant, sourceID)
}

// ---- the HTTP API ----

// ActionSettingsAPI serves the settings routes and the actions.enable executor.
type ActionSettingsAPI struct {
	Auth     *Authenticator
	Roles    *CustomRoleStore
	Audit    AuditProvider
	Settings *ActionSettingsStore
	Creds    *ActionWriteCredentials
	Targets  *ActionTargetStore
	Pending  PendingActionStore
	// Config supplies the read-only limits; nil means the defaults.
	Config ConfigStore
	Now    func() time.Time
}

func (a *ActionSettingsAPI) now() time.Time {
	if a.Now != nil {
		return a.Now()
	}
	return time.Now()
}

func (a *ActionSettingsAPI) ready() bool {
	return a != nil && a.Auth != nil && a.Settings != nil && a.Creds != nil && a.Pending != nil
}

// WithActionSettingsAPI mounts the routes and registers the actions.enable
// executor with the approval queue.
func WithActionSettingsAPI(a *ActionSettingsAPI) ServerOption {
	return func(c *ServerConfig) {
		if a == nil {
			return
		}
		if c.Mux != nil {
			a.Register(c.Mux)
		}
		WithActionExecutor(ActionEnable, a.EnableExecutor())(c)
	}
}

// WithActionProposals mounts the proposal routes (W46-04).
func WithActionProposals(d *ActionProposalDeps) ServerOption {
	return func(c *ServerConfig) {
		if c.Mux != nil {
			RegisterActionProposalRoutes(c.Mux, d)
		}
	}
}

// Register mounts the routes on mux.
func (a *ActionSettingsAPI) Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/actions/settings", a.handleSettings)
	mux.HandleFunc("/api/v1/actions/sources/", a.handleSources)
}

type settingsLevel int

const (
	levelRead   settingsLevel = iota // admin, key.manage or report.read
	levelManage                      // admin or key.manage
	levelAdmin                       // admin only
)

// gate authenticates and applies the level. It answers 401, 403 and 503 itself.
func (a *ActionSettingsAPI) gate(w http.ResponseWriter, r *http.Request, action, resType, id string, level settingsLevel) (AuthPrincipal, bool) {
	if a.Auth == nil {
		writeServiceUnavailable(w, "action settings are unavailable")
		return AuthPrincipal{}, false
	}
	pd, err := a.Auth.AuthenticatePrincipalDetails(r, a.now())
	if err != nil {
		emitAuditEvent(r, a.Audit, "", action, resType, id, AuditOutcomeDenied)
		writeUnauthorized(w)
		return AuthPrincipal{}, false
	}
	perms, admin := principalPermissions(pd, a.Roles)
	ok := false
	msg := ""
	switch level {
	case levelAdmin:
		ok, msg = admin, "administrator role required"
	case levelManage:
		ok, msg = admin || perms["key.manage"], "key.manage permission required"
	default:
		ok, msg = admin || perms["key.manage"] || perms["report.read"], "key.manage or report.read permission required"
	}
	if !ok {
		emitAuditEvent(r, a.Audit, pd.ID, action, resType, id, AuditOutcomeDenied)
		writeForbidden(w, msg)
		return pd, false
	}
	if !a.ready() {
		writeServiceUnavailable(w, "action settings are unavailable")
		return pd, false
	}
	return pd, true
}

func decodeSettingsBody(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, actionSettingsBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		if !rejectOversizeBody(w, err) {
			writeBadRequest(w, "invalid JSON")
		}
		return false
	}
	return true
}

// ---- views ----

type actionSourceSettingView struct {
	SourceID           string `json:"source_id"`
	Name               string `json:"name,omitempty"`
	Provider           string `json:"provider,omitempty"`
	Enabled            bool   `json:"enabled"`
	WriteCredentialRef string `json:"write_credential_ref,omitempty"`
	DefaultKeyRef      string `json:"default_key_ref,omitempty"`
	RotationPeriodDays int    `json:"rotation_period_days,omitempty"`
}

type actionLimitsView struct {
	MaxOpenPerSource  int `json:"max_open_per_source"`
	MaxRunsPerDay     int `json:"max_runs_per_day_per_source"`
	ObservationWindow int `json:"observation_window_days"`
	RollbackGrace     int `json:"rollback_grace_hours"`
}

type actionSettingsView struct {
	TenantEnabled bool                      `json:"tenant_enabled"`
	KillSwitch    bool                      `json:"kill_switch"`
	Sources       []actionSourceSettingView `json:"sources"`
	Limits        actionLimitsView          `json:"limits"`
	// PendingEnableID is the open actions.enable proposal of this tenant, if any.
	PendingEnableID string `json:"pending_enable_id,omitempty"`
}

func (a *ActionSettingsAPI) sourceView(ctx context.Context, row ActionSourceRow, targets map[string]storedActionTarget) actionSourceSettingView {
	v := actionSourceSettingView{SourceID: row.SourceID, Name: row.Name, Provider: row.Provider, Enabled: row.Enabled, WriteCredentialRef: row.WriteRef}
	if e, ok := targets[row.SourceID]; ok {
		t := ActionTargets{KeyRef: e.KeyRef, RotationPeriodDays: e.RotationPeriodDays}
		if validateActionTargets(row.Provider, t) == nil {
			v.DefaultKeyRef, v.RotationPeriodDays = t.KeyRef, t.RotationPeriodDays
		}
	}
	return v
}

func (a *ActionSettingsAPI) targetMap(ctx context.Context) map[string]storedActionTarget {
	if a.Targets == nil {
		return nil
	}
	m, _ := a.Targets.readAll(ctx)
	return m
}

func (a *ActionSettingsAPI) openEnableProposal(ctx context.Context, tenant string) string {
	open, err := a.Pending.List(ctx, "pending")
	if err != nil {
		return ""
	}
	for _, p := range open {
		if p.ActionType == ActionEnable && actionTenant(p.Tenant) == tenant {
			return p.ID
		}
	}
	return ""
}

func (a *ActionSettingsAPI) settingsView(ctx context.Context, tenant string) (actionSettingsView, error) {
	on, err := a.Settings.TenantEnabled(ctx, tenant)
	if err != nil {
		return actionSettingsView{}, err
	}
	rows, err := a.Settings.ListSources(ctx, tenant)
	if err != nil {
		return actionSettingsView{}, err
	}
	lim, _ := LoadActionLimits(ctx, a.Config) // an error reads as the defaults
	tm := a.targetMap(ctx)
	v := actionSettingsView{
		TenantEnabled: on, KillSwitch: ActionsKilled(), Sources: make([]actionSourceSettingView, 0, len(rows)),
		Limits: actionLimitsView{
			MaxOpenPerSource: lim.MaxOpenPerSource, MaxRunsPerDay: lim.MaxRunsPerDay,
			ObservationWindow: int(lim.ObservationWindow / (24 * time.Hour)), RollbackGrace: int(lim.RollbackGrace / time.Hour),
		},
		PendingEnableID: a.openEnableProposal(ctx, tenant),
	}
	for _, row := range rows {
		v.Sources = append(v.Sources, a.sourceView(ctx, row, tm))
	}
	return v, nil
}

// ---- /api/v1/actions/settings ----

// actionSettingsPatch is the body of PUT and PATCH /actions/settings. Sources
// is a convenience for the console: each entry is applied like PUT
// /actions/sources/{id} and /write-credential, in order, stopping at the first
// refusal (earlier entries stay applied and are audited one by one).
type actionSettingsPatch struct {
	TenantEnabled *bool                  `json:"tenant_enabled"`
	Limits        map[string]json.Number `json:"limits"`
	Sources       []actionSourcePatch    `json:"sources"`
}

type actionSourcePatch struct {
	SourceID           string  `json:"source_id"`
	Enabled            *bool   `json:"enabled"`
	WriteCredentialRef *string `json:"write_credential_ref"`
	DefaultKeyRef      *string `json:"default_key_ref"`
	RotationPeriodDays *int    `json:"rotation_period_days"`
}

func (a *ActionSettingsAPI) handleSettings(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.getSettings(w, r)
	case http.MethodPut, http.MethodPatch:
		a.putSettings(w, r)
	default:
		writeMethodNotAllowed(w, "GET, PUT, PATCH")
	}
}

func (a *ActionSettingsAPI) getSettings(w http.ResponseWriter, r *http.Request) {
	pd, ok := a.gate(w, r, "action.settings.read", actionSettingsResource, "", levelRead)
	if !ok {
		return
	}
	v, err := a.settingsView(r.Context(), actionTenant(pd.Tenant))
	if err != nil {
		logging.Warnf("action settings: read failed: %T", err)
		writeServiceUnavailable(w, "action settings are unavailable")
		return
	}
	writeJSONData(w, v)
}

func (a *ActionSettingsAPI) putSettings(w http.ResponseWriter, r *http.Request) {
	const action = "action.settings.update"
	pd, ok := a.gate(w, r, action, actionSettingsResource, "", levelAdmin)
	if !ok {
		return
	}
	tenant := actionTenant(pd.Tenant)
	fail := func(id string, detail ...string) {
		emitAuditEventDetail(r, a.Audit, pd.ID, action, actionSettingsResource, id, AuditOutcomeFailure, auditDetail(detail...))
	}
	var in actionSettingsPatch
	if !decodeSettingsBody(w, r, &in) {
		fail("", "reason", "invalid_json")
		return
	}
	if len(in.Limits) > 0 {
		fail("", "reason", "limits_read_only")
		writeBadRequest(w, "limits are changed through PUT /api/v1/config/{key} (actions.*)")
		return
	}
	if in.TenantEnabled == nil && len(in.Sources) == 0 {
		fail("", "reason", "nothing_to_change")
		writeBadRequest(w, "nothing to change: send tenant_enabled or sources")
		return
	}
	var pendingID string
	if in.TenantEnabled != nil {
		var pe *actionProposalError
		pendingID, pe = a.changeTenant(r, pd, tenant, *in.TenantEnabled)
		if pe != nil {
			writeActionProposalError(w, pe)
			return
		}
	}
	for _, sp := range in.Sources {
		if e := a.applySource(r, pd, tenant, sp); e != nil {
			writeActionProposalError(w, e)
			return
		}
	}
	v, err := a.settingsView(r.Context(), tenant)
	if err != nil {
		writeServiceUnavailable(w, "action settings are unavailable")
		return
	}
	out := struct {
		Settings        actionSettingsView `json:"settings"`
		PendingActionID string             `json:"pending_action_id,omitempty"`
	}{Settings: v, PendingActionID: pendingID}
	if pendingID != "" {
		writeJSONStatus(w, http.StatusAccepted, struct {
			Data any `json:"data"`
		}{Data: out})
		return
	}
	writeJSONData(w, out)
}

// changeTenant turns a tenant off at once, or files (or finds) the actions.enable
// proposal. It audits and returns the proposal id when one was filed.
func (a *ActionSettingsAPI) changeTenant(r *http.Request, pd AuthPrincipal, tenant string, enable bool) (string, *actionProposalError) {
	ctx := r.Context()
	if !enable {
		if err := a.Settings.SetTenantEnabled(ctx, tenant, false, pd.ID, ""); err != nil {
			emitAuditEventDetail(r, a.Audit, pd.ID, "action.settings.tenant_disable", actionSettingsResource, tenant, AuditOutcomeFailure, "")
			return "", apUnavailable()
		}
		emitAuditEvent(r, a.Audit, pd.ID, "action.settings.tenant_disable", actionSettingsResource, tenant, AuditOutcomeSuccess)
		return "", nil
	}
	const act = "action.settings.enable_propose"
	if ActionsKilled() {
		emitAuditEventDetail(r, a.Audit, pd.ID, act, actionSettingsResource, tenant, AuditOutcomeDenied, auditDetail("reason", string(ActionKillSwitch)))
		return "", apErr(http.StatusConflict, "not_enabled", "acting is switched off hub-wide by "+ActionsDisabledEnv)
	}
	if on, err := a.Settings.TenantEnabled(ctx, tenant); err != nil {
		return "", apUnavailable()
	} else if on {
		return "", nil
	}
	if id := a.openEnableProposal(ctx, tenant); id != "" {
		emitAuditEventDetail(r, a.Audit, pd.ID, act, actionSettingsResource, tenant, AuditOutcomeSuccess, auditDetail("pending_action_id", id, "existing", "true"))
		return id, nil
	}
	params, _ := json.Marshal(map[string]string{"tenant": tenant})
	created, err := a.Pending.Create(ctx, PendingAction{
		ActionType: ActionEnable, Params: params, ProposedBy: pd.ID, Tenant: tenant,
		Rationale: "Turn on acting for tenant " + tenant,
	})
	if err != nil {
		emitAuditEventDetail(r, a.Audit, pd.ID, act, actionSettingsResource, tenant, AuditOutcomeFailure, "")
		return "", apUnavailable()
	}
	emitAuditEventDetail(r, a.Audit, pd.ID, act, actionSettingsResource, tenant, AuditOutcomeSuccess, auditDetail("pending_action_id", created.ID))
	return created.ID, nil
}

// EnableExecutor is the queue executor of actions.enable. The queue has
// already checked the approver role and refused the proposer approving their
// own proposal; the executor repeats the role and the expiry, refuses under
// the kill switch, and binds the tenant to the row's own tenant, so an
// executor reached by another path still refuses.
func (a *ActionSettingsAPI) EnableExecutor() ActionExecutor {
	return func(ctx context.Context, action PendingAction, approver AuthPrincipal) (json.RawMessage, error) {
		if action.ActionType != ActionEnable {
			return nil, errActingParams
		}
		if !canApproveActions(approver.Role) {
			return nil, errActingApproverRole
		}
		if approver.ID == "" || approver.ID == action.ProposedBy {
			return nil, errors.New("the proposer cannot approve their own enable request")
		}
		if ActionsKilled() {
			return nil, errors.New("acting is switched off hub-wide by " + ActionsDisabledEnv)
		}
		var p struct {
			Tenant string `json:"tenant"`
		}
		if json.Unmarshal(action.Params, &p) != nil || actionTenant(p.Tenant) != actionTenant(action.Tenant) {
			return nil, errActingParams
		}
		created, err := time.Parse(time.RFC3339, action.CreatedAt)
		if err != nil || a.now().After(created.Add(actingProposalTTL())) {
			return nil, errors.New("the enable request has expired; propose it again")
		}
		tenant := actionTenant(action.Tenant)
		if err := a.Settings.SetTenantEnabled(ctx, tenant, true, approver.ID, action.ID); err != nil {
			return nil, errors.New("the tenant switch could not be changed")
		}
		if a.Audit != nil {
			if err := a.Audit.AppendEntry(ctx, AuditEntry{
				Timestamp: a.now().UTC().Format(time.RFC3339), Action: "action.settings.tenant_enable",
				ActorType: "user", ActorID: approver.ID, ResourceType: actionSettingsResource, ResourceID: tenant,
				Outcome: AuditOutcomeSuccess, ChangeSummary: auditDetail("approval_id", action.ID, "proposed_by", action.ProposedBy), Tenant: tenant,
			}); err != nil {
				logging.Warnf("tenant enable %s: audit append failed: %v", tenant, err)
			}
		}
		return json.Marshal(map[string]any{"tenant": tenant, "enabled": true})
	}
}

// ---- /api/v1/actions/sources/{id}[/write-credential] ----

func (a *ActionSettingsAPI) handleSources(w http.ResponseWriter, r *http.Request) {
	id, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/actions/sources/"), "/")
	if id == "" || len(id) > 200 || (rest != "" && rest != "write-credential") {
		writeNotFound(w, "source not found")
		return
	}
	if rest == "write-credential" {
		switch r.Method {
		case http.MethodPut:
			a.putCredential(w, r, id)
		case http.MethodDelete:
			a.deleteCredential(w, r, id)
		default:
			writeMethodNotAllowed(w, "PUT, DELETE")
		}
		return
	}
	switch r.Method {
	case http.MethodGet:
		a.getSource(w, r, id)
	case http.MethodPut:
		a.putSource(w, r, id)
	default:
		writeMethodNotAllowed(w, "GET, PUT")
	}
}

func sourceNotFound(err error) bool { return errors.Is(err, ErrActionSourceNotFound) }

func (a *ActionSettingsAPI) viewOf(ctx context.Context, tenant, id string) (actionSourceSettingView, error) {
	rows, err := a.Settings.ListSources(ctx, tenant)
	if err != nil {
		return actionSourceSettingView{}, err
	}
	for _, row := range rows {
		if row.SourceID == id {
			return a.sourceView(ctx, row, a.targetMap(ctx)), nil
		}
	}
	return actionSourceSettingView{}, ErrActionSourceNotFound
}

func (a *ActionSettingsAPI) getSource(w http.ResponseWriter, r *http.Request, id string) {
	pd, ok := a.gate(w, r, "action.source.read", actionSourceResource, id, levelRead)
	if !ok {
		return
	}
	v, err := a.viewOf(r.Context(), actionTenant(pd.Tenant), id)
	switch {
	case sourceNotFound(err):
		writeNotFound(w, "source not found")
	case err != nil:
		writeServiceUnavailable(w, "action settings are unavailable")
	default:
		writeJSONData(w, v)
	}
}

func (a *ActionSettingsAPI) putSource(w http.ResponseWriter, r *http.Request, id string) {
	const action = "action.source.update"
	pd, ok := a.gate(w, r, action, actionSourceResource, id, levelManage)
	if !ok {
		return
	}
	var in actionSourcePatch
	if !decodeSettingsBody(w, r, &in) {
		emitAuditEventDetail(r, a.Audit, pd.ID, action, actionSourceResource, id, AuditOutcomeFailure, auditDetail("reason", "invalid_json"))
		return
	}
	in.SourceID = id
	in.WriteCredentialRef = nil // the credential has its own route
	if in.Enabled == nil && in.DefaultKeyRef == nil && in.RotationPeriodDays == nil {
		emitAuditEventDetail(r, a.Audit, pd.ID, action, actionSourceResource, id, AuditOutcomeFailure, auditDetail("reason", "nothing_to_change"))
		writeBadRequest(w, "nothing to change: send enabled, default_key_ref or rotation_period_days")
		return
	}
	tenant := actionTenant(pd.Tenant)
	if e := a.applySource(r, pd, tenant, in); e != nil {
		writeActionProposalError(w, e)
		return
	}
	v, err := a.viewOf(r.Context(), tenant, id)
	if err != nil {
		writeServiceUnavailable(w, "action settings are unavailable")
		return
	}
	writeJSONData(w, v)
}

// applySource applies one source patch and audits each change that happened.
// Order: credential reference, targets, then the switch, so a patch that
// attaches a credential and switches the source on works in one call.
func (a *ActionSettingsAPI) applySource(r *http.Request, pd AuthPrincipal, tenant string, p actionSourcePatch) *actionProposalError {
	ctx := r.Context()
	id := strings.TrimSpace(p.SourceID)
	if id == "" || len(id) > 200 {
		return apErr(http.StatusBadRequest, "bad_request", "source_id is required")
	}
	audit := func(act string, outcome AuditOutcome, kv ...string) {
		emitAuditEventDetail(r, a.Audit, pd.ID, act, actionSourceResource, id, outcome, auditDetail(kv...))
	}
	refuse := func(act string, err error) *actionProposalError {
		e := a.mapSourceError(err)
		out := AuditOutcomeFailure
		if e.Status == http.StatusConflict {
			out = AuditOutcomeDenied
		}
		audit(act, out, "reason", e.Code)
		return e
	}
	if _, err := a.Settings.Source(ctx, tenant, id); err != nil {
		return refuse("action.source.update", err)
	}
	if p.WriteCredentialRef != nil {
		ref := strings.TrimSpace(*p.WriteCredentialRef)
		if ref == "" {
			if err := a.Creds.Detach(ctx, tenant, id); err != nil {
				return refuse("action.source.write_credential.detach", err)
			}
			audit("action.source.write_credential.detach", AuditOutcomeSuccess)
		} else {
			if e := a.attach(r, pd, tenant, id, ref); e != nil {
				return e
			}
		}
	}
	if p.DefaultKeyRef != nil || p.RotationPeriodDays != nil {
		if a.Targets == nil {
			return apUnavailable()
		}
		cur, err := a.Targets.Load(ctx, tenant, id)
		if err != nil {
			return refuse("action.source.targets.update", err)
		}
		if p.DefaultKeyRef != nil {
			cur.KeyRef = strings.TrimSpace(*p.DefaultKeyRef)
		}
		if p.RotationPeriodDays != nil {
			cur.RotationPeriodDays = *p.RotationPeriodDays
		}
		if err := a.Targets.Set(ctx, tenant, id, cur, pd.ID); err != nil {
			return refuse("action.source.targets.update", err)
		}
		// Identifiers only: the key reference is an ARN, which names the key and is not secret,
		// but the audit row records that it changed, not what it is.
		audit("action.source.targets.update", AuditOutcomeSuccess, "has_key", boolStr(cur.KeyRef != ""), "rotation_period_days", itoa(cur.RotationPeriodDays))
	}
	if p.Enabled != nil {
		if *p.Enabled && ActionsKilled() {
			audit("action.source.update", AuditOutcomeDenied, "reason", string(ActionKillSwitch))
			return apErr(http.StatusConflict, "not_enabled", "acting is switched off hub-wide by "+ActionsDisabledEnv)
		}
		if err := a.Settings.SetSourceEnabled(ctx, tenant, id, *p.Enabled); err != nil {
			return refuse("action.source.update", err)
		}
		audit("action.source.update", AuditOutcomeSuccess, "enabled", boolStr(*p.Enabled))
	}
	return nil
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// mapSourceError turns a store error into a fixed-text answer. Nothing from
// a store or credential error is copied.
func (a *ActionSettingsAPI) mapSourceError(err error) *actionProposalError {
	switch {
	case errors.Is(err, ErrActionSourceNotFound):
		return apErr(http.StatusNotFound, "not_found", "source not found")
	case errors.Is(err, ErrActionNeedsCredential):
		return apErr(http.StatusConflict, "no_write_credential", "attach a write credential to this source first")
	case errors.Is(err, ErrWriteCredentialSameAsRead):
		return apErr(http.StatusConflict, "write_credential_same_as_read", "the write credential must differ from the read credential")
	case errors.Is(err, ErrWriteCredentialUnknown):
		return apErr(http.StatusConflict, "unknown_write_credential", "unknown write credential reference")
	case errors.Is(err, ErrActionTargetInvalid):
		return apErr(http.StatusBadRequest, "bad_request", "the key reference or rotation period is not valid for this provider")
	case errors.Is(err, ErrActionTargetsUnavailable):
		return apErr(http.StatusServiceUnavailable, "service_unavailable", "the target could not be stored")
	}
	logging.Warnf("action settings: change failed: %T", err)
	return apUnavailable()
}

func (a *ActionSettingsAPI) attach(r *http.Request, pd AuthPrincipal, tenant, id, ref string) *actionProposalError {
	const act = "action.source.write_credential.attach"
	if ActionsKilled() {
		emitAuditEventDetail(r, a.Audit, pd.ID, act, actionSourceResource, id, AuditOutcomeDenied, auditDetail("reason", string(ActionKillSwitch)))
		return apErr(http.StatusConflict, "not_enabled", "acting is switched off hub-wide by "+ActionsDisabledEnv)
	}
	if err := a.Creds.Attach(r.Context(), tenant, id, ref); err != nil {
		e := a.mapSourceError(err)
		out := AuditOutcomeFailure
		if e.Status == http.StatusConflict {
			out = AuditOutcomeDenied
		}
		emitAuditEventDetail(r, a.Audit, pd.ID, act, actionSourceResource, id, out, auditDetail("reason", e.Code))
		return e
	}
	// The reference is the stored credential's id (a name, never a value).
	emitAuditEventDetail(r, a.Audit, pd.ID, act, actionSourceResource, id, AuditOutcomeSuccess, auditDetail("credential_id", ref))
	return nil
}

type writeCredentialBody struct {
	WriteCredentialRef string `json:"write_credential_ref"`
}

func (a *ActionSettingsAPI) putCredential(w http.ResponseWriter, r *http.Request, id string) {
	const action = "action.source.write_credential.attach"
	pd, ok := a.gate(w, r, action, actionSourceResource, id, levelManage)
	if !ok {
		return
	}
	var in writeCredentialBody
	if !decodeSettingsBody(w, r, &in) {
		emitAuditEventDetail(r, a.Audit, pd.ID, action, actionSourceResource, id, AuditOutcomeFailure, auditDetail("reason", "invalid_json"))
		return
	}
	if strings.TrimSpace(in.WriteCredentialRef) == "" {
		emitAuditEventDetail(r, a.Audit, pd.ID, action, actionSourceResource, id, AuditOutcomeFailure, auditDetail("reason", "bad_request"))
		writeBadRequest(w, "write_credential_ref is required")
		return
	}
	tenant := actionTenant(pd.Tenant)
	if _, err := a.Settings.Source(r.Context(), tenant, id); err != nil {
		e := a.mapSourceError(err)
		emitAuditEventDetail(r, a.Audit, pd.ID, action, actionSourceResource, id, AuditOutcomeFailure, auditDetail("reason", e.Code))
		writeActionProposalError(w, e)
		return
	}
	if e := a.attach(r, pd, tenant, id, strings.TrimSpace(in.WriteCredentialRef)); e != nil {
		writeActionProposalError(w, e)
		return
	}
	v, err := a.viewOf(r.Context(), tenant, id)
	if err != nil {
		writeServiceUnavailable(w, "action settings are unavailable")
		return
	}
	writeJSONData(w, v)
}

func (a *ActionSettingsAPI) deleteCredential(w http.ResponseWriter, r *http.Request, id string) {
	const action = "action.source.write_credential.detach"
	pd, ok := a.gate(w, r, action, actionSourceResource, id, levelManage)
	if !ok {
		return
	}
	tenant := actionTenant(pd.Tenant)
	if _, err := a.Settings.Source(r.Context(), tenant, id); err != nil {
		e := a.mapSourceError(err)
		emitAuditEventDetail(r, a.Audit, pd.ID, action, actionSourceResource, id, AuditOutcomeFailure, auditDetail("reason", e.Code))
		writeActionProposalError(w, e)
		return
	}
	// Detaching is allowed under the kill switch: it only removes capability.
	if err := a.Creds.Detach(r.Context(), tenant, id); err != nil {
		e := a.mapSourceError(err)
		emitAuditEventDetail(r, a.Audit, pd.ID, action, actionSourceResource, id, AuditOutcomeFailure, auditDetail("reason", e.Code))
		writeActionProposalError(w, e)
		return
	}
	emitAuditEvent(r, a.Audit, pd.ID, action, actionSourceResource, id, AuditOutcomeSuccess)
	v, err := a.viewOf(r.Context(), tenant, id)
	if err != nil {
		writeServiceUnavailable(w, "action settings are unavailable")
		return
	}
	writeJSONData(w, v)
}
