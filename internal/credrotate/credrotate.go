// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package credrotate rotates the credentials Kryptkeeper stores for its own
// automation (W47-04, W47-05, W47-06, D-341, D-385): the SSH key of a managed
// target, the password of an automation account, and a Vault or OpenBao
// AppRole secret id. It is one action type, access.credential.rotate, class B,
// that plugs into the cryptoact engine; the approval queue, the run worker and
// the verify and undo handling are the engine's.
//
// # What a rotation does
//
// Every kind has the same shape. The new secret is sealed and staged as the
// pending version in credversions before anything on the target changes, so a
// crash never loses the new secret. The target then accepts the new secret
// while the old one still works, the new secret is proven by a login, and only
// then does the stored current version switch. The old secret is retired last,
// or, for an AppRole, when the grace period ends.
//
//	ssh_key    stage, append the public key to the account's own authorized_keys,
//	           log in with the new key, switch, remove the old key line.
//	           Invariant: after every step and every undo step the key that
//	           credversions.Current returns logs in.
//	password   stage, change the password over the account's own session with
//	           old and new on standard input, switch, verify. A password has
//	           one value on the target at a time, so there is a window in which
//	           the stored current version does not log in; the previous and
//	           pending versions are kept so one stored version always does.
//	approle    create a new secret id, stage, log in with it, switch. The old
//	           accessor is destroyed by Finalize when the grace period has
//	           passed and the new secret is verified, so undo works until then.
//
// # Credential payloads
//
// The sealed payload is the JSON the rest of the product already reads. Only
// the one field of the secret is replaced; every other field (sudo_*,
// keystore_*, host_public_key) is carried over unchanged.
//
//	ssh_key    private_key_pem, user, host_public_key, port
//	password   user, password, host_public_key, port
//	approle    base_url, role_name, role_id, secret_id, mount (default
//	           approle), namespace; secret_id_accessor is kept up to date
//
// A credential that is referenced by more than one managed target, that has a
// Blocked target, or that already has a previous or pending version is not
// rotated.
//
// # Secrets
//
// A secret exists in memory, in a sealed credversions envelope and on the
// target, nowhere else. It is never in a plan, a run record, an error or a log
// line, and a password travels only on standard input of the remote command.
package credrotate

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"golang.org/x/crypto/ssh"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
)

// ActionType is the registry key and the approval queue's action type.
const ActionType = "access.credential.rotate"

// ResourceKind is the plan's resource kind. The resource id and the source id
// of a rotation plan are both the credential's id.
const ResourceKind = "outbound_credential"

// Kind is what is rotated.
type Kind string

const (
	KindSSHKey   Kind = "ssh_key"
	KindPassword Kind = "password"
	KindAppRole  Kind = "approle"
)

// Errors. Messages carry no secret and no remote output.
var (
	ErrNotConfigured    = errors.New("credrotate: rotation is not configured")
	ErrNotRotatable     = errors.New("credrotate: the credential is not one Kryptkeeper can rotate")
	ErrTargetBlocked    = errors.New("credrotate: the target is Blocked")
	ErrSharedCredential = errors.New("credrotate: more than one managed target uses this credential")
	ErrNoTarget         = errors.New("credrotate: no managed target uses this credential")
	ErrKeyLineNotFound  = errors.New("credrotate: the old key is not in the account's authorized_keys")
	ErrLoginFailed      = errors.New("credrotate: login failed")
	ErrRemote           = errors.New("credrotate: the remote command failed")
	ErrBadStep          = errors.New("credrotate: step is not one this action planned")
	ErrUnsafeEdit       = errors.New("credrotate: refusing an authorized_keys edit that would lock the account out")
	ErrVaultCall        = errors.New("credrotate: the vault call failed")
	ErrNotFound         = errors.New("credrotate: credential not found")
)

// Versions is the part of credversions.Store the rotation uses.
type Versions interface {
	Current(ctx context.Context, tenant, ref string) (credversions.Version, error)
	Versions(ctx context.Context, tenant, ref string) ([]credversions.Version, error)
	BeginRotation(ctx context.Context, tenant, ref, newEnvelope string) (credversions.Version, error)
	Switch(ctx context.Context, tenant, ref string, grace time.Duration) (credversions.Version, error)
	MarkVerified(ctx context.Context, tenant, ref string) error
	SwitchBack(ctx context.Context, tenant, ref string) (credversions.Version, error)
	Abort(ctx context.Context, tenant, ref string) error
	Purge(ctx context.Context, tenant, ref string) error
	GetPolicy(ctx context.Context, tenant, ref string) (credversions.Policy, error)
	RecordResult(ctx context.Context, tenant, ref string, result credversions.Result) error
}

var _ Versions = (*credversions.Store)(nil)

// Sealer seals and opens a credential payload with the outbound credential
// store's encryption. credversions only ever sees the sealed form.
type Sealer interface {
	Seal(plaintext []byte) (string, error)
	Open(envelope string) ([]byte, error)
}

// Target is what the hub knows about where a credential is used.
type Target struct {
	Tenant string
	Ref    string
	// Host is the managed target's address; Port 0 means the payload's port or 22.
	Host string
	Port int
	// HostKey is the operator-confirmed SSH host key pin in authorized_keys
	// format. It wins over the credential's host_public_key.
	HostKey string
	// Blocked is the reason the target is Blocked; empty when it is not.
	Blocked string
	// Targets is how many managed targets reference the credential.
	Targets int
}

// Targets resolves where a credential is used.
type Targets interface {
	// Lookup describes the target of a credential. An AppRole has none and
	// returns a Target with Targets 0.
	Lookup(ctx context.Context, tenant, ref string) (Target, error)
	// TenantOf finds the tenant of a credential for Verify, which has none.
	TenantOf(ctx context.Context, ref string) (string, error)
}

// DialSpec is one SSH login.
type DialSpec struct {
	Host     string
	Port     int
	User     string
	HostKey  ssh.PublicKey
	Signer   ssh.Signer // public key login, or
	Password []byte     // password login
}

// Shell runs commands over one login. Standard input is the only way a secret
// reaches a command.
type Shell interface {
	RunStdin(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error)
	Close() error
}

// Dialer opens a Shell. The host key is always pinned.
type Dialer interface {
	Dial(ctx context.Context, spec DialSpec) (Shell, error)
}

// Rotator holds what every kind needs. Versions, Sealer and Targets are
// required; Dialer for the SSH kinds; HTTP for AppRole.
type Rotator struct {
	Versions Versions
	Sealer   Sealer
	Targets  Targets
	Dialer   Dialer
	// HTTP returns the egress-guarded client for a Vault address.
	HTTP func(baseURL string) *http.Client
	Now  func() time.Time
	// Grace is how long the previous version is kept; default
	// credversions.DefaultGrace.
	Grace time.Duration
	// Rand is the entropy source; crypto/rand when nil.
	Rand io.Reader
}

func (r *Rotator) now() time.Time {
	if r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

func (r *Rotator) grace() time.Duration {
	if r.Grace > 0 {
		return r.Grace
	}
	return credversions.DefaultGrace
}

func (r *Rotator) rand() io.Reader {
	if r.Rand != nil {
		return r.Rand
	}
	return rand.Reader
}

func (r *Rotator) ready() error {
	if r == nil || r.Versions == nil || r.Sealer == nil || r.Targets == nil {
		return ErrNotConfigured
	}
	return nil
}

// Payload is a credential's JSON with unknown fields kept as they were.
type Payload map[string]json.RawMessage

func (p Payload) str(k string) string {
	var s string
	if raw, ok := p[k]; ok {
		_ = json.Unmarshal(raw, &s) // a missing or malformed field reads as empty, which the caller rejects
	}
	return s
}

func (p Payload) set(k, v string) {
	raw, _ := json.Marshal(v)
	p[k] = raw
}

func (p Payload) num(k string) int {
	var n int
	if raw, ok := p[k]; ok {
		_ = json.Unmarshal(raw, &n) // a missing or malformed field reads as empty, which the caller rejects
	}
	return n
}

func (p Payload) clone() Payload {
	out := make(Payload, len(p))
	for k, v := range p {
		out[k] = append(json.RawMessage(nil), v...)
	}
	return out
}

// KindOf says what a payload can be rotated as, from the fields it holds.
func KindOf(p Payload) (Kind, error) {
	switch {
	case p.str("private_key_pem") != "":
		return KindSSHKey, nil
	case p.str("secret_id") != "" && p.str("role_id") != "":
		return KindAppRole, nil
	case p.str("password") != "" && p.str("user") != "":
		return KindPassword, nil
	}
	return "", ErrNotRotatable
}

func (r *Rotator) open(v credversions.Version) (Payload, error) {
	plain, err := r.Sealer.Open(v.Envelope)
	if err != nil {
		return nil, ErrNotRotatable
	}
	defer clear(plain)
	var p Payload
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, ErrNotRotatable // the decoder's text can quote the payload
	}
	return p, nil
}

func (r *Rotator) seal(p Payload) (string, error) {
	plain, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	defer clear(plain)
	return r.Sealer.Seal(plain)
}

// state is where the versions of one credential stand.
type state struct {
	cur             credversions.Version
	pending, prev   *credversions.Version
	hasPend, hasPre bool
}

func (r *Rotator) state(ctx context.Context, tenant, ref string) (state, error) {
	var s state
	cur, err := r.Versions.Current(ctx, tenant, ref)
	if errors.Is(err, credversions.ErrNotFound) {
		return s, ErrNotFound
	} else if err != nil {
		return s, err
	}
	s.cur = cur
	all, err := r.Versions.Versions(ctx, tenant, ref)
	if err != nil {
		return s, err
	}
	for i := range all {
		v := all[i]
		switch v.Status {
		case credversions.StatusPending:
			s.pending, s.hasPend = &v, true
		case credversions.StatusPrevious:
			s.prev, s.hasPre = &v, true
		}
	}
	return s, nil
}

// switched reports that a pending version was promoted and not yet dropped.
func (s state) switched() bool { return !s.hasPend && s.hasPre }

// inFlight reports that this rotation already staged its version: a pending
// one, or one switched and not yet verified. A previous version beside a
// verified current one is an earlier rotation's, and blocks a new one.
func (s state) inFlight() bool {
	return s.hasPend || (s.switched() && s.cur.VerifiedAt.IsZero())
}

// idle reports that no rotation is in progress.
func (s state) idle() bool { return !s.hasPend && !s.hasPre }

// randomString returns n characters from a shell- and JSON-safe alphabet.
func (r *Rotator) randomString(n int) (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_.:+="
	buf := make([]byte, n)
	if _, err := io.ReadFull(r.rand(), buf); err != nil {
		return "", err
	}
	out := make([]byte, n)
	for i, b := range buf {
		out[i] = alphabet[int(b)%len(alphabet)]
	}
	clear(buf)
	return string(out), nil
}

// markerFor is the comment that tags the key lines this credential's rotation
// adds, so a cleanup removes only its own leftovers.
func markerFor(tenant, ref string) string {
	sum := sha256.Sum256([]byte(tenant + "/" + ref))
	return "kk-rot-" + hex.EncodeToString(sum[:4])
}

// Action is the cryptoact action for access.credential.rotate.
type Action struct{ r *Rotator }

// NewAction returns the action over r.
func NewAction(r *Rotator) *Action { return &Action{r: r} }

var _ cryptoact.Action = (*Action)(nil)

func (*Action) Type() string           { return ActionType }
func (*Action) Class() cryptoact.Class { return cryptoact.ClassB }

// Preview reports the label of one credential kind
// (docs/release/PREVIEW_REGISTER.md): the AppRole secret id is proven; SSH keys
// and Linux passwords are not, and an unknown kind keeps the label.
func (*Action) Preview(kind Kind) bool { return kind != KindAppRole }

// PreviewPlan is Preview for the plan's kind (cryptoact.IsPreview).
func (a *Action) PreviewPlan(_ context.Context, _ string, p cryptoact.Plan) bool {
	return a.Preview(Kind(p.Before["kind"]))
}

func fmtTime(t time.Time) string { return t.UTC().Format(cryptoact.TimeFormat) }

// Plan is the read-only dry run. It logs in with the current credential to
// prove it works and, for an SSH key, reads authorized_keys.
func (a *Action) Plan(ctx context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	if err := a.r.ready(); err != nil {
		return cryptoact.Plan{}, err
	}
	j, err := a.r.newJob(ctx, req.Tenant, req.ResourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	if err := j.precondition(ctx); err != nil {
		return cryptoact.Plan{}, err
	}
	now := a.r.now()
	res := cryptoact.Resource{SourceID: j.ref, Kind: ResourceKind, ID: j.ref}
	before, after, steps, undo, err := j.describe(ctx)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	for i := range steps {
		steps[i].N, steps[i].Target = i+1, j.ref
	}
	for i := range undo {
		undo[i].N, undo[i].Target = i+1, j.ref
	}
	p := cryptoact.Plan{
		ActionType: ActionType, Class: cryptoact.ClassB, Resource: res,
		Before: before, After: after, Steps: steps, Undo: undo,
		RetainUntil: fmtTime(now.Add(a.r.grace())), PlannedAt: fmtTime(now),
	}
	if err := p.Validate(); err != nil {
		return cryptoact.Plan{}, err
	}
	return p, nil
}

// Execute carries out one planned step, after re-reading its precondition.
func (a *Action) Execute(ctx context.Context, in cryptoact.StepInput) error {
	j, h, err := a.dispatch(ctx, in, false)
	if err != nil {
		return err
	}
	return h(j, ctx)
}

// Undo carries out one planned undo step. Every undo step is a no-op when
// there is nothing to undo.
func (a *Action) Undo(ctx context.Context, in cryptoact.StepInput) error {
	j, h, err := a.dispatch(ctx, in, true)
	if err != nil {
		return err
	}
	return h(j, ctx)
}

// Verify proves the new current credential on the target, marks it verified
// and records the result on the policy.
func (a *Action) Verify(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	if err := a.r.ready(); err != nil {
		return cryptoact.VerifyResult{}, err
	}
	ref := plan.Resource.ID
	tenant, err := a.r.Targets.TenantOf(ctx, ref)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	j, err := a.r.newJobKind(ctx, tenant, ref, Kind(plan.Before["kind"]))
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	res, err := j.verify(ctx)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	if res.OK {
		if err := a.r.Versions.MarkVerified(ctx, tenant, ref); err != nil {
			return cryptoact.VerifyResult{}, err
		}
		_ = a.r.Versions.RecordResult(ctx, tenant, ref, credversions.ResultSucceeded) // bookkeeping only; the run result already carries the outcome
	}
	return res, nil
}

type stepFn func(j *job, ctx context.Context) error

func (a *Action) dispatch(ctx context.Context, in cryptoact.StepInput, undo bool) (*job, stepFn, error) {
	if err := a.r.ready(); err != nil {
		return nil, nil, err
	}
	steps := in.Plan.Steps
	if undo {
		steps = in.Plan.Undo
	}
	if in.Step.N < 1 || in.Step.N > len(steps) || steps[in.Step.N-1].Call != in.Step.Call {
		return nil, nil, ErrBadStep
	}
	if in.Plan.Resource.ID == "" || in.Step.Target != in.Plan.Resource.ID {
		return nil, nil, ErrBadStep
	}
	j, err := a.r.newJobKind(ctx, in.Tenant, in.Plan.Resource.ID, Kind(in.Plan.Before["kind"]))
	if err != nil {
		return nil, nil, err
	}
	table := executeTable
	if undo {
		table = undoTable
	}
	h, ok := table[in.Step.Call]
	if !ok {
		return nil, nil, ErrBadStep
	}
	return j, h, nil
}

// executeTable and undoTable map a step's call name to its handler. A call
// name belongs to one kind, so a plan cannot run another kind's step.
var executeTable = map[string]stepFn{
	callStageSSH:        (*job).stageSSH,
	callInstallKey:      (*job).installNewKey,
	callVerifyNewKey:    (*job).verifyNewKey,
	callSwitch:          (*job).switchVersion,
	callRemoveOldKey:    (*job).removeOldKey,
	callStagePassword:   (*job).stagePassword,
	callChangePassword:  (*job).changePassword,
	callStageAppRole:    (*job).stageAppRole,
	callVerifyNewSecret: (*job).verifyNewSecret,
}

var undoTable = map[string]stepFn{
	callRestoreOldKey:     (*job).restoreOldKey,
	callSwitchBack:        (*job).switchBack,
	callRemoveNewKey:      (*job).removeNewKey,
	callRevertPassword:    (*job).revertPassword,
	callRevokeNewSecretID: (*job).revokeNewSecretIDs,
}

// Call names. They are in the plan the approver reads.
const (
	callStageSSH          = "stage_new_ssh_key"
	callInstallKey        = "append_public_key"
	callVerifyNewKey      = "login_with_new_key"
	callSwitch            = "switch_current_version"
	callRemoveOldKey      = "remove_old_key_line"
	callStagePassword     = "stage_new_password"
	callChangePassword    = "change_password"
	callStageAppRole      = "create_new_secret_id"
	callVerifyNewSecret   = "login_with_new_secret_id"
	callRestoreOldKey     = "restore_old_key_line"
	callSwitchBack        = "switch_back_version"
	callRemoveNewKey      = "remove_new_key_line"
	callRevertPassword    = "revert_password"
	callRevokeNewSecretID = "destroy_unreferenced_secret_ids"
)

// job is one rotation of one credential, as seen by one step.
type job struct {
	r      *Rotator
	tenant string
	ref    string
	kind   Kind
	target Target
}

func (r *Rotator) newJob(ctx context.Context, tenant, ref string) (*job, error) {
	return r.newJobKind(ctx, tenant, ref, "")
}

// newJobKind loads the credential. An empty kind is detected from the payload;
// a given kind must agree with it, so a plan cannot be replayed on a payload
// of another shape.
func (r *Rotator) newJobKind(ctx context.Context, tenant, ref string, want Kind) (*job, error) {
	st, err := r.state(ctx, tenant, ref)
	if err != nil {
		return nil, err
	}
	p, err := r.open(st.cur)
	if err != nil {
		return nil, err
	}
	got, err := KindOf(p)
	if err != nil {
		return nil, err
	}
	if want != "" && want != got {
		return nil, ErrNotRotatable
	}
	t := Target{Tenant: tenant, Ref: ref}
	if got != KindAppRole {
		t, err = r.Targets.Lookup(ctx, tenant, ref)
		if err != nil {
			return nil, err
		}
	}
	return &job{r: r, tenant: tenant, ref: ref, kind: got, target: t}, nil
}

// precondition is design rule 4 for a rotation: the credential has a free
// previous slot, its target is not Blocked, and exactly one managed target
// uses it. It changes nothing.
func (j *job) precondition(ctx context.Context) error {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return err
	}
	if !st.idle() {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, credversions.ErrPreviousBusy)
	}
	return j.targetOK()
}

func (j *job) targetOK() error {
	if j.kind == KindAppRole {
		return nil
	}
	switch {
	case j.target.Blocked != "":
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, ErrTargetBlocked)
	case j.target.Targets > 1:
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, ErrSharedCredential)
	case j.target.Targets < 1 || j.target.Host == "":
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, ErrNoTarget)
	}
	return nil
}

func (j *job) describe(ctx context.Context) (before, after map[string]string, steps, undo []cryptoact.PlannedStep, err error) {
	switch j.kind {
	case KindSSHKey:
		return j.describeSSH(ctx)
	case KindPassword:
		return j.describePassword(ctx)
	case KindAppRole:
		return j.describeAppRole(ctx)
	}
	return nil, nil, nil, nil, ErrNotRotatable
}

// switchVersion makes the pending version current. It is idempotent: a switch
// already made reads as done.
func (j *job) switchVersion(ctx context.Context) error {
	_, err := j.r.Versions.Switch(ctx, j.tenant, j.ref, j.r.grace())
	if errors.Is(err, credversions.ErrNoPending) {
		st, serr := j.r.state(ctx, j.tenant, j.ref)
		if serr == nil && st.switched() {
			return nil
		}
	}
	return err
}

// switchBack makes the previous version current again, or drops a pending one.
// With nothing in progress it does nothing.
func (j *job) switchBack(ctx context.Context) error {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return err
	}
	switch {
	case st.hasPend:
		if err := j.r.Versions.Abort(ctx, j.tenant, j.ref); err != nil && !errors.Is(err, credversions.ErrNoPending) {
			return err
		}
	case st.switched():
		if _, err := j.r.Versions.SwitchBack(ctx, j.tenant, j.ref); err != nil && !errors.Is(err, credversions.ErrNoPrevious) {
			return err
		}
	}
	_ = j.r.Versions.RecordResult(ctx, j.tenant, j.ref, credversions.ResultRolledBack) // bookkeeping only; the run result already carries the outcome
	return nil
}

// UndoAllowed is asked before an undo run changes anything: the previous
// version must still be kept, or there is nothing to go back to (the grace
// period ended and the version was dropped).
func (r *Rotator) UndoAllowed(ctx context.Context, tenant string, plan cryptoact.Plan) error {
	if err := r.ready(); err != nil {
		return err
	}
	st, err := r.state(ctx, tenant, plan.Resource.ID)
	if err != nil {
		return err
	}
	if !st.switched() {
		return credversions.ErrNoPrevious
	}
	return nil
}

// UndoSwitch runs a rotation plan's undo steps directly, inside the grace
// period. The hub does not call it: undoing a done rotation is a new, approved
// run (cryptoact.ReversibleB). It stays for the tests and for an operator tool.
// A rotation uses no write credential, so the steps need no rollback mark.
func (r *Rotator) UndoSwitch(ctx context.Context, plan cryptoact.Plan, tenant string) error {
	if err := r.ready(); err != nil {
		return err
	}
	if st, err := r.state(ctx, tenant, plan.Resource.ID); err != nil {
		return err
	} else if !st.switched() {
		return credversions.ErrNoPrevious // the grace period is over, or nothing was rotated
	}
	a := NewAction(r)
	for i, s := range plan.Undo {
		if err := a.Undo(ctx, cryptoact.StepInput{Tenant: tenant, RunID: "undo", Plan: plan, Step: plan.Undo[i]}); err != nil {
			return fmt.Errorf("undo step %d (%s): %w", s.N, s.Call, err)
		}
	}
	return nil
}

// verify proves the stored current credential on the target.
func (j *job) verify(ctx context.Context) (cryptoact.VerifyResult, error) {
	switch j.kind {
	case KindSSHKey:
		return j.verifySSH(ctx)
	case KindPassword:
		return j.verifyPassword(ctx)
	case KindAppRole:
		return j.verifyAppRole(ctx)
	}
	return cryptoact.VerifyResult{}, ErrNotRotatable
}
