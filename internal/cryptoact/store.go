// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// State is the state of one run.
type State string

const (
	StateApproved           State = "approved"
	StateRunning            State = "running"
	StateVerifying          State = "verifying"
	StateDone               State = "done"
	StateRollingBack        State = "rolling_back"
	StateRolledBack         State = "rolled_back"
	StateNeedsAttention     State = "needs_attention"
	StatePreconditionFailed State = "precondition_failed"
	StateCancelled          State = "cancelled"
)

// transitions is the whole state machine. Every terminal state has no exit:
// undoing a done run is a new proposal and a new run.
var transitions = map[State][]State{
	StateApproved:    {StateRunning, StateCancelled},
	StateRunning:     {StateVerifying, StateRollingBack, StatePreconditionFailed},
	StateVerifying:   {StateDone, StateRollingBack},
	StateRollingBack: {StateRolledBack, StateNeedsAttention},
}

// Terminal reports whether a run in s never moves again.
func (s State) Terminal() bool { return len(transitions[s]) == 0 }

// Active reports whether a run in s holds its resource.
func (s State) Active() bool {
	switch s {
	case StateApproved, StateRunning, StateVerifying, StateRollingBack:
		return true
	}
	return false
}

// CanMove reports whether from -> to is a legal transition.
func CanMove(from, to State) bool {
	for _, t := range transitions[from] {
		if t == to {
			return true
		}
	}
	return false
}

// Step phases and outcomes recorded in a run.
const (
	PhaseExecute = "execute"
	PhaseUndo    = "undo"
	StepOK       = "ok"
	StepFailed   = "failed"
)

// StepRecord is one finished step. ErrorClass is a short code, never an error
// message, so a provider response cannot leak into the record.
type StepRecord struct {
	Phase      string `json:"phase"`
	N          int    `json:"n"`
	State      string `json:"state"`
	ErrorClass string `json:"error_class,omitempty"`
	At         string `json:"at"`
}

// Run is one stored run. PlanJSON is the frozen plan exactly as approved.
type Run struct {
	ID, Tenant, ApprovalID string
	State                  State
	PlanJSON               []byte
	PlanHash               string
	Steps                  []StepRecord
	Verify                 *VerifyResult
	Undo                   []StepRecord
	ErrorClass             string
	PlanCreatedAt          time.Time
	CreatedAt              time.Time
	StartedAt, FinishedAt  *time.Time
}

// Plan decodes the stored plan.
func (r Run) Plan() (Plan, error) {
	var p Plan
	if err := json.Unmarshal(r.PlanJSON, &p); err != nil {
		return Plan{}, fmt.Errorf("decode stored plan: %w", err)
	}
	return p, nil
}

// NextStep is the 1-based number of the next execute step to run, which is how
// a crashed run resumes after a fresh precondition check.
func (r Run) NextStep() int { return nextStep(r.Steps) }

// NextUndoStep is the same for the undo phase.
func (r Run) NextUndoStep() int { return nextStep(r.Undo) }

func nextStep(recs []StepRecord) int {
	n := 1
	for _, s := range recs {
		if s.State == StepOK && s.N >= n {
			n = s.N + 1
		}
	}
	return n
}

// Store keeps action runs.
type Store struct {
	db       *sql.DB
	postgres bool
	window   time.Duration
}

// DefaultFreshness is how long an approved plan stays startable (design rule 3).
const DefaultFreshness = time.Hour

func NewStore(db *sql.DB, postgres bool) *Store {
	return &Store{db: db, postgres: postgres, window: DefaultFreshness}
}

// WithFreshness overrides the plan freshness window.
func (s *Store) WithFreshness(d time.Duration) *Store { s.window = d; return s }

// q rewrites "?" placeholders for Postgres.
func (s *Store) q(query string) string {
	if !s.postgres {
		return query
	}
	var b strings.Builder
	n := 0
	for _, r := range query {
		if r == '?' {
			n++
			fmt.Fprintf(&b, "$%d", n)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func stamp(t time.Time) string { return t.UTC().Format(TimeFormat) }

func newID() (string, error) {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return "run_" + hex.EncodeToString(b[:]), nil
}

// CreateInput creates a run from an approved plan.
type CreateInput struct {
	Tenant     string
	Plan       Plan
	ApprovalID string
}

// Create stores the frozen plan and its hash for an approved proposal. A run
// without an approval id is refused, as is a plan that fails Validate or a
// second active run on the same resource.
func (s *Store) Create(ctx context.Context, in CreateInput, now time.Time) (Run, error) {
	if strings.TrimSpace(in.ApprovalID) == "" {
		return Run{}, ErrNoApproval
	}
	if err := in.Plan.Validate(); err != nil {
		return Run{}, err
	}
	planJSON, err := in.Plan.Marshal()
	if err != nil {
		return Run{}, err
	}
	planned, _ := time.Parse(TimeFormat, in.Plan.PlannedAt)
	id, err := newID()
	if err != nil {
		return Run{}, err
	}
	_, err = s.db.ExecContext(ctx, s.q(`INSERT INTO action_runs
		(id, tenant, source_id, resource_kind, resource_id, action_type, class, plan, plan_hash, approval_id, state, plan_created_at, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`),
		id, in.Tenant, in.Plan.Resource.SourceID, in.Plan.Resource.Kind, in.Plan.Resource.ID, in.Plan.ActionType,
		string(in.Plan.Class), string(planJSON), HashBytes(planJSON), in.ApprovalID, string(StateApproved), stamp(planned), stamp(now))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return Run{}, ErrResourceBusy
		}
		return Run{}, fmt.Errorf("create run: %w", err)
	}
	return s.Get(ctx, in.Tenant, id)
}

const runCols = `id, tenant, approval_id, state, plan, plan_hash, steps, verify_result, undo_record, error_class, plan_created_at, created_at, started_at, finished_at`

func scanRun(sc interface{ Scan(...any) error }) (Run, error) {
	var (
		r                          Run
		state, plan, steps, ver, u string
		pc, ca                     string
		sa, fa                     sql.NullString
	)
	if err := sc.Scan(&r.ID, &r.Tenant, &r.ApprovalID, &state, &plan, &r.PlanHash, &steps, &ver, &u, &r.ErrorClass, &pc, &ca, &sa, &fa); err != nil {
		return Run{}, err
	}
	r.State, r.PlanJSON = State(state), []byte(plan)
	if err := json.Unmarshal([]byte(steps), &r.Steps); err != nil {
		return Run{}, fmt.Errorf("decode steps: %w", err)
	}
	if ver != "" {
		r.Verify = &VerifyResult{}
		if err := json.Unmarshal([]byte(ver), r.Verify); err != nil {
			return Run{}, fmt.Errorf("decode verify: %w", err)
		}
	}
	if u != "" {
		if err := json.Unmarshal([]byte(u), &r.Undo); err != nil {
			return Run{}, fmt.Errorf("decode undo: %w", err)
		}
	}
	r.PlanCreatedAt, _ = time.Parse(TimeFormat, pc)
	r.CreatedAt, _ = time.Parse(TimeFormat, ca)
	if sa.Valid {
		t, _ := time.Parse(TimeFormat, sa.String)
		r.StartedAt = &t
	}
	if fa.Valid {
		t, _ := time.Parse(TimeFormat, fa.String)
		r.FinishedAt = &t
	}
	return r, nil
}

// Get returns a run of the tenant.
func (s *Store) Get(ctx context.Context, tenant, id string) (Run, error) {
	r, err := scanRun(s.db.QueryRowContext(ctx, s.q(`SELECT `+runCols+` FROM action_runs WHERE tenant = ? AND id = ?`), tenant, id))
	if errors.Is(err, sql.ErrNoRows) {
		return Run{}, ErrRunNotFound
	}
	return r, err
}

// move is the one place a state changes: a compare-and-set from the state the
// caller read. extra holds additional "col = ?" assignments and their args.
// The plan, its hash and the approval id are never assigned anywhere.
func (s *Store) move(ctx context.Context, tenant, id string, from, to State, now time.Time, extra string, args ...any) error {
	if !CanMove(from, to) {
		return fmt.Errorf("%w: %s -> %s", ErrBadTransition, from, to)
	}
	set := "state = ?"
	all := []any{string(to)}
	if extra != "" {
		set += ", " + extra
		all = append(all, args...)
	}
	if to.Terminal() {
		set += ", finished_at = ?"
		all = append(all, stamp(now))
	}
	if from == StateApproved && to == StateRunning {
		set += ", started_at = ?"
		all = append(all, stamp(now))
	}
	all = append(all, tenant, id, string(from))
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE action_runs SET `+set+` WHERE tenant = ? AND id = ? AND state = ?`), all...)
	if err != nil {
		return fmt.Errorf("move run: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: run is no longer %s", ErrBadTransition, from)
	}
	return nil
}

// Start moves an approved run to running. It refuses when the stored plan no
// longer hashes to the stored hash, when that hash differs from the one the
// approver approved, or when the plan is older than the freshness window; in
// each case the run is cancelled so it stops holding its resource.
func (s *Store) Start(ctx context.Context, tenant, id, approvedHash string, now time.Time) error {
	r, err := s.Get(ctx, tenant, id)
	if err != nil {
		return err
	}
	if r.State != StateApproved {
		return fmt.Errorf("%w: %s -> %s", ErrBadTransition, r.State, StateRunning)
	}
	refuse := func(class string, why error) error {
		if err := s.move(ctx, tenant, id, StateApproved, StateCancelled, now, "error_class = ?", class); err != nil {
			return err
		}
		return why
	}
	if HashBytes(r.PlanJSON) != r.PlanHash || r.PlanHash != approvedHash {
		return refuse("plan_hash_mismatch", ErrPlanHashMismatch)
	}
	if now.Sub(r.PlanCreatedAt) > s.window {
		return refuse("plan_stale", ErrPlanStale)
	}
	return s.move(ctx, tenant, id, StateApproved, StateRunning, now, "")
}

// Cancel ends an approved run that never started.
func (s *Store) Cancel(ctx context.Context, tenant, id, class string, now time.Time) error {
	return s.move(ctx, tenant, id, StateApproved, StateCancelled, now, "error_class = ?", class)
}

// RecordStep records a finished execute or undo step. It is idempotent by
// step number: a step already recorded ok is left as it is, so a resumed run
// never duplicates it. Execute steps are recorded while running, undo steps
// while rolling back.
func (s *Store) RecordStep(ctx context.Context, tenant, id string, rec StepRecord, now time.Time) error {
	r, err := s.Get(ctx, tenant, id)
	if err != nil {
		return err
	}
	list, col := &r.Steps, "steps"
	switch {
	case rec.Phase == PhaseExecute && r.State == StateRunning:
	case rec.Phase == PhaseUndo && r.State == StateRollingBack:
		list, col = &r.Undo, "undo_record"
	default:
		return fmt.Errorf("%w: %s step while %s", ErrBadTransition, rec.Phase, r.State)
	}
	if rec.State != StepOK && rec.State != StepFailed {
		return fmt.Errorf("%w: step state", ErrInvalidPlan)
	}
	for _, e := range *list {
		if e.N == rec.N && e.State == StepOK {
			return nil
		}
	}
	rec.At = stamp(now)
	*list = append(*list, rec)
	b, _ := json.Marshal(*list)
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE action_runs SET `+col+` = ? WHERE tenant = ? AND id = ? AND state = ?`), string(b), tenant, id, string(r.State))
	if err != nil {
		return fmt.Errorf("record step: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("%w: run moved", ErrBadTransition)
	}
	return nil
}

// BeginVerify moves a run whose steps all finished to verifying.
func (s *Store) BeginVerify(ctx context.Context, tenant, id string, now time.Time) error {
	return s.move(ctx, tenant, id, StateRunning, StateVerifying, now, "")
}

// RecordVerify stores the verify result and moves the run to done when it
// matched, or to rolling_back when it did not.
func (s *Store) RecordVerify(ctx context.Context, tenant, id string, v VerifyResult, now time.Time) error {
	b, _ := json.Marshal(v)
	if v.OK {
		return s.move(ctx, tenant, id, StateVerifying, StateDone, now, "verify_result = ?", string(b))
	}
	return s.move(ctx, tenant, id, StateVerifying, StateRollingBack, now, "verify_result = ?, error_class = ?", string(b), "verify_failed")
}

// BeginRollback starts the plan's undo after a failed step or a switch flipped
// mid-run, with a short error class.
func (s *Store) BeginRollback(ctx context.Context, tenant, id, class string, now time.Time) error {
	return s.move(ctx, tenant, id, StateRunning, StateRollingBack, now, "error_class = ?", class)
}

// FailPrecondition ends a run that stopped before changing anything. It is
// refused once any step has been recorded; use BeginRollback then.
func (s *Store) FailPrecondition(ctx context.Context, tenant, id string, now time.Time) error {
	r, err := s.Get(ctx, tenant, id)
	if err != nil {
		return err
	}
	if len(r.Steps) > 0 {
		return fmt.Errorf("%w: steps already ran, roll back instead", ErrBadTransition)
	}
	return s.move(ctx, tenant, id, StateRunning, StatePreconditionFailed, now, "error_class = ?", "precondition_failed")
}

// FinishRollback ends the undo: rolled_back when it worked, needs_attention
// when it did not.
func (s *Store) FinishRollback(ctx context.Context, tenant, id string, ok bool, now time.Time) error {
	if ok {
		return s.move(ctx, tenant, id, StateRollingBack, StateRolledBack, now, "")
	}
	return s.move(ctx, tenant, id, StateRollingBack, StateNeedsAttention, now, "")
}
