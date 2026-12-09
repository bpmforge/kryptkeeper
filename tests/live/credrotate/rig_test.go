// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotatelive_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/credrotate"
	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
)

const tenant = "acme"

// rig is one hub's worth of state: a migrated SQLite database, the real
// credversions store on it, the real run store and the real sealer.
type rig struct {
	t      *testing.T
	db     *sql.DB
	dir    string
	clk    *clock
	sealer *bootstrap.OutboundSealer
	vers   *credversions.Store
	runs   *cryptoact.Store
}

func newRig(t *testing.T) *rig {
	t.Helper()
	t.Setenv("APP_CREDENTIAL_STORE_PASSPHRASE", "live-proof-passphrase-not-a-secret")
	db, dir := freshDB(t)
	t.Setenv("KRYPTKEEPER_DATA_DIR", dir)
	sl := bootstrap.NewOutboundSealerFromEnv()
	if sl == nil {
		t.Fatal("no sealer")
	}
	clk := newClock()
	r := &rig{t: t, db: db, dir: dir, clk: clk, sealer: sl}
	r.vers = credversions.NewStore(db, false, credversions.WithClock(clk.now), credversions.WithEnvelopeCheck(func(env string) error {
		_, err := sl.Open(env)
		return err
	}))
	r.runs = cryptoact.NewStore(db, false)
	return r
}

// addCredential stores a payload as an outbound credential's own envelope.
func (r *rig) addCredential(id string, typ string, payload map[string]any) {
	r.t.Helper()
	plain, _ := json.Marshal(payload)
	env, err := r.sealer.Seal(plain)
	if err != nil {
		r.t.Fatal(err)
	}
	ts := r.clk.now().Add(-100 * 24 * time.Hour).Format(time.RFC3339)
	if _, err := r.db.Exec(`INSERT INTO outbound_credentials (id, name, credential_type, tenant, envelope, created_at, updated_at, source, secret_changed_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, 'local', ?)`, id, id, typ, tenant, env, ts, ts, ts); err != nil {
		r.t.Fatal(err)
	}
}

// addTarget inserts a managed target row that uses the credential.
func (r *rig) addTarget(id, name, host, credRef, hostPin string) {
	r.t.Helper()
	ts := r.clk.now().Format(time.RFC3339)
	if _, err := r.db.Exec(`INSERT INTO managed_targets (id, name, host, discovery_mode, install_mode, credential_ref, install_server_type, ssh_host_key, tenant, created_at, updated_at, last_scanned_at)
		VALUES (?, ?, ?, 'none', 'ssh', ?, 'nginx', ?, ?, ?, ?, ?)`, id, name, host, credRef, hostPin, tenant, ts, ts, ts); err != nil {
		r.t.Fatal(err)
	}
}

// payload opens the credential's current version.
func (r *rig) payload(ref string) credrotate.Payload {
	r.t.Helper()
	v, err := r.vers.Current(context.Background(), tenant, ref)
	if err != nil {
		r.t.Fatal(err)
	}
	plain, err := r.sealer.Open(v.Envelope)
	if err != nil {
		r.t.Fatal(err)
	}
	var p credrotate.Payload
	if err := json.Unmarshal(plain, &p); err != nil {
		r.t.Fatal(err)
	}
	return p
}

func (p strMap) get(k string) string { return p[k] }

type strMap map[string]string

// flat reads a payload's string fields.
func flat(p credrotate.Payload) strMap {
	m := strMap{}
	for k, raw := range p {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			m[k] = s
		}
	}
	return m
}

// statuses lists the slots a credential's versions occupy.
func (r *rig) statuses(ref string) []string {
	vs, err := r.vers.Versions(context.Background(), tenant, ref)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, v := range vs {
		out = append(out, string(v.Status))
	}
	return out
}

// dbTargets is the same query as the hub's credTargets (cmd/kryptkeeper).
type dbTargets struct{ db *sql.DB }

func (c dbTargets) Lookup(ctx context.Context, ten, ref string) (credrotate.Target, error) {
	rows, err := c.db.QueryContext(ctx, `SELECT host, COALESCE(ssh_host_key, ''), COALESCE(blocked_kind, '')
		FROM managed_targets WHERE credential_ref = ? AND tenant = ?`, ref, ten)
	if err != nil {
		return credrotate.Target{}, err
	}
	defer rows.Close()
	t := credrotate.Target{Tenant: ten, Ref: ref}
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

func (c dbTargets) TenantOf(ctx context.Context, ref string) (string, error) {
	var ten string
	err := c.db.QueryRowContext(ctx, `SELECT tenant FROM outbound_credentials WHERE id = ?`, ref).Scan(&ten)
	if errors.Is(err, sql.ErrNoRows) {
		return "", credrotate.ErrNotFound
	}
	return ten, err
}

// rotator is the production Rotator over the rig. The HTTP client is plain: the
// hub's own client requires HTTPS, and the lab servers run in dev mode on
// loopback (see README, "What this does not prove").
func (r *rig) rotator() *credrotate.Rotator {
	return &credrotate.Rotator{
		Versions: r.vers, Sealer: r.sealer, Targets: dbTargets{r.db}, Dialer: credrotate.SSHDialer{},
		HTTP: func(string) *http.Client { return &http.Client{Timeout: 20 * time.Second} },
		Now:  r.clk.now, Grace: time.Hour,
	}
}

// ---- running actions through the real worker and run store ----

// faultAction wraps the real action. crashAt kills the run right after the nth
// step call applied and before the worker recorded it. Hooks see every call.
type faultAction struct {
	cryptoact.Action
	mu         sync.Mutex
	calls      int
	crashAt    int
	cancel     context.CancelFunc
	beforeCall func(n int, call string)
	afterCall  func(n int, call string, err error)
	errs       []string
}

func (f *faultAction) step(ctx context.Context, in cryptoact.StepInput, inner func(context.Context, cryptoact.StepInput) error) error {
	f.mu.Lock()
	f.calls++
	n := f.calls
	f.mu.Unlock()
	if f.beforeCall != nil {
		f.beforeCall(n, in.Step.Call)
	}
	err := inner(ctx, in)
	if err != nil {
		f.mu.Lock()
		f.errs = append(f.errs, err.Error())
		f.mu.Unlock()
	}
	if f.afterCall != nil {
		f.afterCall(n, in.Step.Call, err)
	}
	if err == nil && n == f.crashAt {
		f.cancel()
		return context.Canceled
	}
	return err
}

func (f *faultAction) Execute(ctx context.Context, in cryptoact.StepInput) error {
	return f.step(ctx, in, f.Action.Execute)
}

func (f *faultAction) Undo(ctx context.Context, in cryptoact.StepInput) error {
	return f.step(ctx, in, f.Action.Undo)
}

func (r *rig) worker(act cryptoact.Action) *cryptoact.Worker {
	reg := cryptoact.NewRegistry()
	if err := reg.Register(act); err != nil {
		r.t.Fatal(err)
	}
	return &cryptoact.Worker{Store: r.runs, Registry: reg, Now: r.clk.now}
}

func (r *rig) newRun(plan cryptoact.Plan) (id, hash string) {
	r.t.Helper()
	hash, err := plan.Hash()
	if err != nil {
		r.t.Fatal(err)
	}
	run, err := r.runs.Create(context.Background(), cryptoact.CreateInput{Tenant: tenant, Plan: plan, ApprovalID: "approval-live"}, r.clk.now())
	if err != nil {
		r.t.Fatal(err)
	}
	return run.ID, hash
}

// planWith is the dry run through the action's own Plan.
func planWith(act cryptoact.Action, ref string) (cryptoact.Plan, error) {
	return act.Plan(context.Background(), cryptoact.PlanRequest{Tenant: tenant, SourceID: ref, ResourceID: ref})
}

// matrix runs a scenario once to completion, then once for each step call with
// the hub killed right after that call applied and before the run recorded it:
// the invariant is checked at the kill, a fresh worker resumes, and the run
// must end the same way. build returns a fresh scenario each time.
type scenario struct {
	act       cryptoact.Action
	rig       *rig
	reset     func() // called by build before use
	invariant func(where string)
	hook      func(f *faultAction)
	plan      cryptoact.Plan
}

func (sc *scenario) wrap(crashAt int, cancel func()) *faultAction {
	f := &faultAction{Action: sc.act, crashAt: crashAt, cancel: cancel}
	if sc.hook != nil {
		sc.hook(f)
	}
	return f
}

func (sc *scenario) drive() (cryptoact.Run, *faultAction, error) {
	id, hash := sc.rig.newRun(sc.plan)
	f := sc.wrap(0, func() {})
	run, err := sc.rig.worker(f).Run(context.Background(), tenant, id, hash)
	return run, f, err
}

func (sc *scenario) killAt(k int) (cryptoact.Run, *faultAction, error) {
	id, hash := sc.rig.newRun(sc.plan)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := sc.wrap(k, cancel)
	if _, err := sc.rig.worker(f).Run(ctx, tenant, id, hash); err == nil {
		return cryptoact.Run{}, f, errors.New("the run was not interrupted")
	}
	sc.invariant("after the kill at call " + itoa(k))
	f2 := sc.wrap(0, func() {})
	run, err := sc.rig.worker(f2).Run(context.Background(), tenant, id, hash)
	return run, f2, err
}

func itoa(n int) string { return string(appendInt(nil, n)) }

func appendInt(b []byte, n int) []byte {
	if n >= 10 {
		b = appendInt(b, n/10)
	}
	return append(b, byte('0'+n%10))
}

func mustSigner(t testing.TB, pemText string) ssh.Signer {
	t.Helper()
	s, err := ssh.ParsePrivateKey([]byte(pemText))
	if err != nil {
		t.Fatal(err)
	}
	return s
}
