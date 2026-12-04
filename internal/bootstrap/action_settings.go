// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// W46-03 (D-379, D-380, D-384): the settings that gate acting. Everything is
// off until someone turns it on, and KRYPTKEEPER_ACTIONS_DISABLED beats every
// stored setting. The tenant switch and the per-source switch are rows, not
// config keys, so they are tenant-bound; the blast-radius numbers are
// hub-wide config keys with the D-384 defaults.

// ActionsDisabledEnv is the kill switch. It is read from the hub's
// environment only; no API, config key or database row can change it.
const ActionsDisabledEnv = "KRYPTKEEPER_ACTIONS_DISABLED"

const (
	configKeyActionMaxOpen     = "actions.max_open_per_source"
	configKeyActionMaxRuns     = "actions.max_runs_per_day_per_source"
	configKeyActionObservation = "actions.observation_window_days"
	configKeyActionRollback    = "actions.rollback_grace_hours"
	configCategoryActions      = "actions"

	// D-384 defaults.
	ActionDefaultMaxOpenPerSource = 5
	ActionDefaultMaxRunsPerDay    = 3
	ActionDefaultObservationDays  = 7
	ActionDefaultRollbackHours    = 24
)

// The numeric limits are registered by W46-03's config_store.go line
// (actionSettingDefs...); they are plain, non-secret keys.
var (
	actionMaxOpenDef     = configKeyDef{Key: configKeyActionMaxOpen, EnvVar: "KRYPTKEEPER_ACTIONS_MAX_OPEN_PER_SOURCE", Category: configCategoryActions}
	actionMaxRunsDef     = configKeyDef{Key: configKeyActionMaxRuns, EnvVar: "KRYPTKEEPER_ACTIONS_MAX_RUNS_PER_DAY", Category: configCategoryActions}
	actionObservationDef = configKeyDef{Key: configKeyActionObservation, EnvVar: "KRYPTKEEPER_ACTIONS_OBSERVATION_DAYS", Category: configCategoryActions}
	actionRollbackDef    = configKeyDef{Key: configKeyActionRollback, EnvVar: "KRYPTKEEPER_ACTIONS_ROLLBACK_GRACE_HOURS", Category: configCategoryActions}
)

// ActionSettingDefs lists the config keys this ticket adds, for the registry.
func ActionSettingDefs() []configKeyDef {
	return []configKeyDef{actionMaxOpenDef, actionMaxRunsDef, actionObservationDef, actionRollbackDef, actionTargetsDef}
}

func boundedInt(lo, hi int) func(string) error {
	return func(value string) error {
		n, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || n < lo || n > hi {
			return fmt.Errorf("must be a whole number from %d to %d", lo, hi)
		}
		return nil
	}
}

var (
	validateActionMaxOpen     = boundedInt(1, 50)
	validateActionMaxRuns     = boundedInt(1, 50)
	validateActionObservation = boundedInt(1, 90)
	validateActionRollback    = boundedInt(1, 168)
)

// ActionLimits are the blast-radius settings (D-384).
type ActionLimits struct {
	MaxOpenPerSource  int
	MaxRunsPerDay     int
	ObservationWindow time.Duration
	RollbackGrace     time.Duration
}

func actionIntSetting(ctx context.Context, store ConfigStore, def configKeyDef, validate func(string) error, fallback int) (int, error) {
	v, err := codeScanSetting(ctx, store, def)
	if err != nil {
		return fallback, err
	}
	if v == "" || validate(v) != nil {
		return fallback, nil // unset or out of range: the safe default, never a wider limit
	}
	n, _ := strconv.Atoi(v)
	return n, nil
}

// LoadActionLimits reads the four limits: a database override, else the
// environment, else the D-384 default. A bad stored value reads as the default.
func LoadActionLimits(ctx context.Context, store ConfigStore) (ActionLimits, error) {
	l := ActionLimits{}
	var err error
	var n int
	if l.MaxOpenPerSource, err = actionIntSetting(ctx, store, actionMaxOpenDef, validateActionMaxOpen, ActionDefaultMaxOpenPerSource); err != nil {
		return defaultActionLimits(), err
	}
	if l.MaxRunsPerDay, err = actionIntSetting(ctx, store, actionMaxRunsDef, validateActionMaxRuns, ActionDefaultMaxRunsPerDay); err != nil {
		return defaultActionLimits(), err
	}
	if n, err = actionIntSetting(ctx, store, actionObservationDef, validateActionObservation, ActionDefaultObservationDays); err != nil {
		return defaultActionLimits(), err
	}
	l.ObservationWindow = time.Duration(n) * 24 * time.Hour
	if n, err = actionIntSetting(ctx, store, actionRollbackDef, validateActionRollback, ActionDefaultRollbackHours); err != nil {
		return defaultActionLimits(), err
	}
	l.RollbackGrace = time.Duration(n) * time.Hour
	return l, nil
}

func defaultActionLimits() ActionLimits {
	return ActionLimits{
		MaxOpenPerSource:  ActionDefaultMaxOpenPerSource,
		MaxRunsPerDay:     ActionDefaultMaxRunsPerDay,
		ObservationWindow: ActionDefaultObservationDays * 24 * time.Hour,
		RollbackGrace:     ActionDefaultRollbackHours * time.Hour,
	}
}

// ActionsKilled reports whether the kill switch is set. It fails closed: any
// value other than empty or an explicit false counts as set, so a typo
// cannot leave acting on.
func ActionsKilled() bool {
	v := strings.TrimSpace(os.Getenv(ActionsDisabledEnv))
	if v == "" {
		return false
	}
	on, err := strconv.ParseBool(v)
	return err != nil || on
}

// ActionRefusal names why acting is not available, with the missing setting.
type ActionRefusal string

const (
	ActionAllowed           ActionRefusal = ""
	ActionKillSwitch        ActionRefusal = "kill_switch"
	ActionTenantOff         ActionRefusal = "tenant_disabled"
	ActionSourceOff         ActionRefusal = "source_disabled"
	ActionNoWriteCredential ActionRefusal = "no_write_credential"
)

// ActionAvailability is the answer of the gate. Missing is the setting an
// operator must change, in the words the API answers not_enabled with.
type ActionAvailability struct {
	Allowed bool          `json:"allowed"`
	Reason  ActionRefusal `json:"reason,omitempty"`
	Missing string        `json:"missing,omitempty"`
}

var (
	// ErrActionSourceNotFound covers a missing source and a source of another tenant alike.
	ErrActionSourceNotFound = errors.New("source not found")
	// ErrActionApprovalRequired: enabling a tenant needs the approval id of the queue proposal.
	ErrActionApprovalRequired = errors.New("enabling actions needs an approved proposal")
	// ErrActionNeedsCredential: a source cannot act without a write credential.
	ErrActionNeedsCredential = errors.New("source has no write credential")
)

// ActionSettingsStore reads and writes the tenant and source switches.
type ActionSettingsStore struct {
	db       *sql.DB
	postgres bool
	now      func() time.Time
}

// NewActionSettingsStore wraps the hub database after migration 000408.
func NewActionSettingsStore(db *sql.DB, postgres bool) *ActionSettingsStore {
	return &ActionSettingsStore{db: db, postgres: postgres, now: time.Now}
}

func (s *ActionSettingsStore) q(query string) string {
	if s.postgres {
		return rebindToDollar(query)
	}
	return query
}

func actionTenant(t string) string {
	if t = strings.TrimSpace(t); t == "" {
		return DefaultTenant
	}
	return t
}

// TenantEnabled reports a tenant's switch. No row means off.
func (s *ActionSettingsStore) TenantEnabled(ctx context.Context, tenant string) (bool, error) {
	var on bool
	err := s.db.QueryRowContext(ctx, s.q(`SELECT enabled FROM action_tenant_settings WHERE tenant = ?`), actionTenant(tenant)).Scan(&on)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return on, err
}

// SetTenantEnabled flips a tenant's switch. Turning it on needs the id of the
// queue approval that authorised it (D-379: the first thing the queue
// approves) and a named actor; turning it off needs neither. The caller
// audits the change.
func (s *ActionSettingsStore) SetTenantEnabled(ctx context.Context, tenant string, enabled bool, changedBy, approvalID string) error {
	if enabled && (strings.TrimSpace(approvalID) == "" || strings.TrimSpace(changedBy) == "") {
		return ErrActionApprovalRequired
	}
	if !enabled {
		approvalID = ""
	}
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO action_tenant_settings (tenant, enabled, changed_by, approval_id, updated_at)
VALUES (?, ?, ?, ?, ?)
ON CONFLICT (tenant) DO UPDATE SET enabled = excluded.enabled, changed_by = excluded.changed_by,
  approval_id = excluded.approval_id, updated_at = excluded.updated_at`),
		actionTenant(tenant), enabled, changedBy, approvalID, s.now().UTC().Format(time.RFC3339))
	return err
}

// ActionSourceRow is one source of a tenant with its acting columns, for the
// settings API. WriteRef is the credential's id, never a value.
type ActionSourceRow struct {
	SourceID string
	Name     string
	Provider string
	Enabled  bool
	WriteRef string
}

// ListSources lists a tenant's sources with their acting state, by name.
func (s *ActionSettingsStore) ListSources(ctx context.Context, tenant string) ([]ActionSourceRow, error) {
	t := actionTenant(tenant)
	rows, err := s.db.QueryContext(ctx, s.q(`SELECT id, name, provider, act_enabled, act_credential_ref
FROM crypto_sources WHERE `+actionTenantClause+` ORDER BY name, id`), t, t)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ActionSourceRow
	for rows.Next() {
		var r ActionSourceRow
		if err := rows.Scan(&r.SourceID, &r.Name, &r.Provider, &r.Enabled, &r.WriteRef); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ActionSourceState is a source's acting columns. The write credential is a
// reference (an id), never a value.
type ActionSourceState struct {
	SourceID string
	Tenant   string
	Provider string
	Enabled  bool
	ReadRef  string
	WriteRef string
}

const actionTenantClause = `(tenant = ? OR (? = 'default' AND tenant = ''))`

// Source loads a source of the tenant. A source of another tenant is not found.
func (s *ActionSettingsStore) Source(ctx context.Context, tenant, sourceID string) (ActionSourceState, error) {
	t := actionTenant(tenant)
	st := ActionSourceState{SourceID: sourceID, Tenant: t}
	err := s.db.QueryRowContext(ctx, s.q(`SELECT provider, act_enabled, credential_ref, act_credential_ref
FROM crypto_sources WHERE id = ? AND `+actionTenantClause), sourceID, t, t).
		Scan(&st.Provider, &st.Enabled, &st.ReadRef, &st.WriteRef)
	if errors.Is(err, sql.ErrNoRows) {
		return st, ErrActionSourceNotFound
	}
	return st, err
}

// SetSourceEnabled flips a source's switch. Turning it on needs a write
// credential on the source.
func (s *ActionSettingsStore) SetSourceEnabled(ctx context.Context, tenant, sourceID string, enabled bool) error {
	if enabled {
		st, err := s.Source(ctx, tenant, sourceID)
		if err != nil {
			return err
		}
		if st.WriteRef == "" {
			return ErrActionNeedsCredential
		}
	}
	return s.updateSource(ctx, tenant, sourceID, `act_enabled = ?`, enabled)
}

func (s *ActionSettingsStore) updateSource(ctx context.Context, tenant, sourceID, set string, args ...any) error {
	t := actionTenant(tenant)
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE crypto_sources SET `+set+` WHERE id = ? AND `+actionTenantClause), append(args, sourceID, t, t)...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrActionSourceNotFound
	}
	return nil
}

// setWriteRef stores the reference. Clearing it also turns the source off.
func (s *ActionSettingsStore) setWriteRef(ctx context.Context, tenant, sourceID, ref string) error {
	if ref == "" {
		return s.updateSource(ctx, tenant, sourceID, `act_credential_ref = '', act_enabled = FALSE`)
	}
	return s.updateSource(ctx, tenant, sourceID, `act_credential_ref = ?`, ref)
}

// Gate answers whether acting is available for a source, in the order the
// design lists: kill switch, tenant, source, credential. It is called at
// propose, at approve and between every step of a run. The kill switch is
// checked first and needs no database, so it still works when the store is down.
func (s *ActionSettingsStore) Gate(ctx context.Context, tenant, sourceID string) (ActionAvailability, error) {
	if ActionsKilled() {
		return ActionAvailability{Reason: ActionKillSwitch, Missing: ActionsDisabledEnv + " is set"}, nil
	}
	on, err := s.TenantEnabled(ctx, tenant)
	if err != nil {
		return ActionAvailability{}, err
	}
	if !on {
		return ActionAvailability{Reason: ActionTenantOff, Missing: "actions.enabled for this tenant"}, nil
	}
	st, err := s.Source(ctx, tenant, sourceID)
	if err != nil {
		return ActionAvailability{}, err
	}
	if !st.Enabled {
		return ActionAvailability{Reason: ActionSourceOff, Missing: "act_enabled on the source"}, nil
	}
	if st.WriteRef == "" {
		return ActionAvailability{Reason: ActionNoWriteCredential, Missing: "act_credential_ref on the source"}, nil
	}
	return ActionAvailability{Allowed: true}, nil
}
