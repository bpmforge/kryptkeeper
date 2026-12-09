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
	"strings"
	"time"

	"kryptkeeper/internal/agentinstall"
	"kryptkeeper/internal/privexec"
	"kryptkeeper/internal/stepdown"
)

// Adapters that give the step-down executor (internal/stepdown, W47-07/08)
// access to the hub's stores. The stepdown package does not import this one;
// the hub's wiring (cmd/kryptkeeper/acting_stepdown.go) builds these and hands
// them over. Nothing here returns a secret to its caller: the narrow key pair
// is generated and sealed inside CreateNarrow, and only its public half comes
// back out.

// StepdownBackends bundles the adapters.
type StepdownBackends struct {
	Plans   stepdown.Plans
	Targets stepdown.Targets
	Creds   stepdown.Credentials
	Hosts   stepdown.Hosts
}

// NewStepdownBackends builds the adapters over the hub's stores. It returns nil
// when a store the executor needs is not configured (no database, no
// credential passphrase).
func NewStepdownBackends(db *sql.DB, postgres bool) *StepdownBackends {
	creds := newOutboundCredentialStoreFromEnv()
	targets := newManagedTargetStoreFromEnv()
	if db == nil || creds == nil || targets == nil {
		return nil
	}
	plans := NewPrivilegePlanStore(db, postgres)
	if err := plans.EnsureSchema(context.Background()); err != nil {
		return nil
	}
	sb := &stepdownStores{plans: plans, targets: targets, creds: creds}
	return &StepdownBackends{Plans: sb, Targets: sb, Creds: sb, Hosts: sb}
}

type stepdownStores struct {
	plans   *PrivilegePlanStore
	targets ManagedTargetStore
	creds   OutboundCredentialStore
	// dial is the SSH dial; nil means the production dial.
	dial sshDialFunc
}

// ---- plans ----

func toStepdownHost(h PlanHost) stepdown.HostPlan {
	out := stepdown.HostPlan{TargetID: h.TargetID, TargetName: h.TargetName, Platform: h.Platform,
		CurrentCredentialID: h.CurrentCredentialID, CurrentClass: h.CurrentClass, ProposedAccount: h.ProposedAccount,
		ProposedClass: h.ProposedClass, NotLabProven: h.NotLabProven}
	for _, c := range h.Commands {
		out.Commands = append(out.Commands, stepdown.Command{Purpose: c.Purpose, Text: c.Text})
	}
	for _, it := range h.Items {
		if it.Path != "" {
			out.ItemPaths = append(out.ItemPaths, it.Path)
		}
	}
	return out
}

func hostOf(p *PrivilegePlan, targetID string) (PlanHost, bool) {
	if p == nil {
		return PlanHost{}, false
	}
	for _, h := range p.Hosts {
		if h.TargetID == targetID {
			return h, true
		}
	}
	return PlanHost{}, false
}

func mapPlanErr(err error) error {
	switch {
	case errors.Is(err, ErrPlanNotFound):
		return stepdown.ErrPlanNotFound
	case errors.Is(err, ErrPlanIntegrity):
		return stepdown.ErrPlanIntegrity
	}
	return err
}

// Latest returns the newest snapshot of the tenant that lists the host.
func (s *stepdownStores) Latest(ctx context.Context, tenant, targetID string) (stepdown.Snapshot, error) {
	recs, err := s.plans.List(ctx, tenant) // newest first
	if err != nil {
		return stepdown.Snapshot{}, err
	}
	for i, r := range recs {
		full, err := s.plans.Get(ctx, r.ID)
		if err != nil {
			return stepdown.Snapshot{}, mapPlanErr(err)
		}
		if h, ok := hostOf(full.Plan, targetID); ok {
			return stepdown.Snapshot{SHA256: full.SHA256, Newest: i == 0, Host: toStepdownHost(h)}, nil
		}
	}
	return stepdown.Snapshot{}, stepdown.ErrPlanNotFound
}

// BySHA returns the snapshot with that hash, re-hashed by the store.
func (s *stepdownStores) BySHA(ctx context.Context, tenant, sha, targetID string) (stepdown.Snapshot, error) {
	recs, err := s.plans.List(ctx, tenant)
	if err != nil {
		return stepdown.Snapshot{}, err
	}
	for i, r := range recs {
		if r.SHA256 != sha {
			continue
		}
		full, err := s.plans.Get(ctx, r.ID)
		if err != nil {
			return stepdown.Snapshot{}, mapPlanErr(err)
		}
		h, ok := hostOf(full.Plan, targetID)
		if !ok {
			return stepdown.Snapshot{}, stepdown.ErrPlanNotFound
		}
		return stepdown.Snapshot{SHA256: full.SHA256, Newest: i == 0, Host: toStepdownHost(h)}, nil
	}
	return stepdown.Snapshot{}, stepdown.ErrPlanNotFound
}

// ---- targets ----

func (s *stepdownStores) Get(ctx context.Context, tenant, id string) (stepdown.Target, error) {
	t, err := s.targets.Get(ctx, id)
	if err != nil || normalizeTenant(t.Tenant) != normalizeTenant(tenant) {
		return stepdown.Target{}, stepdown.ErrNotFound
	}
	out := stepdown.Target{ID: t.ID, Name: t.Name, Tenant: normalizeTenant(t.Tenant), CredentialRef: t.CredentialRef, InstallMode: t.InstallMode}
	if ss, ok := s.targets.(targetStateStore); ok {
		if states, err := ss.TargetStates(ctx); err == nil {
			st := states[id]
			out.Blocked = st.BlockedKind != ""
			if at, err := time.Parse(time.RFC3339, st.LastScannedAt); err == nil {
				out.LastScanAt = at
			}
		}
	}
	return out, nil
}

func (s *stepdownStores) CredentialUsers(ctx context.Context, tenant, ref string) ([]string, error) {
	list, err := s.targets.List(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, t := range list {
		if t.CredentialRef == ref && normalizeTenant(t.Tenant) == normalizeTenant(tenant) {
			out = append(out, t.ID)
		}
	}
	return out, nil
}

func (s *stepdownStores) SetCredentialRef(ctx context.Context, tenant, id, ref string) error {
	if _, err := s.Get(ctx, tenant, id); err != nil {
		return err
	}
	// The new reference must be a credential of the same tenant: a plan or a
	// stored parameter that names another tenant's credential must not move a
	// target onto it.
	if _, err := s.Meta(ctx, tenant, ref); err != nil {
		return err
	}
	_, err := s.targets.Update(ctx, id, ManagedTargetUpdate{CredentialRef: &ref})
	return err
}

// ---- credentials ----

func (s *stepdownStores) Meta(ctx context.Context, tenant, ref string) (stepdown.CredMeta, error) {
	m, err := s.creds.Get(ctx, ref)
	if err != nil || normalizeTenant(m.Tenant) != normalizeTenant(tenant) {
		return stepdown.CredMeta{}, stepdown.ErrNotFound
	}
	return stepdown.CredMeta{ID: m.ID, Tenant: normalizeTenant(m.Tenant), Local: m.Source != "external", Bootstrap: m.Bootstrap,
		Privileged: m.Privileged, BootstrapState: m.BootstrapState}, nil
}

// CreateNarrow stores the narrow account's credential: a fresh key pair, the
// host key and port of the privileged credential, helper mode with the pinned
// helper hash. The private half is sealed by the store and never returned.
func (s *stepdownStores) CreateNarrow(ctx context.Context, tenant, id, name, privRef, account string) error {
	if _, err := s.creds.Get(ctx, id); err == nil {
		// Idempotent only for the tenant's own credential; the id of another
		// tenant's is not "already created".
		if _, err := s.Meta(ctx, tenant, id); err != nil {
			return err
		}
		return nil
	}
	if _, err := s.Meta(ctx, tenant, privRef); err != nil {
		return err
	}
	raw, err := s.creds.Resolve(ctx, privRef)
	if err != nil {
		return errors.New("privileged credential cannot be read")
	}
	defer zeroize(raw)
	var priv sshCredentialPayload
	if err := json.Unmarshal(raw, &priv); err != nil || priv.HostPublicKey == "" {
		return errors.New("privileged credential is not the documented ssh_key shape")
	}
	keyPEM, _, err := stepdown.GenerateKey("")
	if err != nil {
		return err
	}
	defer zeroize(keyPEM)
	payload := sshCredentialPayload{PrivateKeyPEM: string(keyPEM), HostPublicKey: priv.HostPublicKey, User: account, Port: priv.Port,
		SudoMode: string(privexec.ModeHelper), HelperSHA256: privexec.HelperSHA256()}
	b, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	defer zeroize(b)
	if _, err := s.creds.Create(ctx, id, name, CredentialTypeSSHKey, tenant, b); err != nil {
		return errors.New("narrow credential could not be stored")
	}
	return nil
}

func (s *stepdownStores) NarrowPublicKey(ctx context.Context, tenant, id string) (string, error) {
	if _, err := s.Meta(ctx, tenant, id); err != nil {
		return "", err
	}
	raw, err := s.creds.Resolve(ctx, id)
	if err != nil {
		return "", stepdown.ErrNotFound
	}
	defer zeroize(raw)
	var p sshCredentialPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return "", errors.New("narrow credential is not the documented ssh_key shape")
	}
	pem := []byte(p.PrivateKeyPEM)
	defer zeroize(pem)
	return stepdown.PublicLineOf(pem, "kryptkeeper-stepdown")
}

func (s *stepdownStores) Delete(ctx context.Context, tenant, id string) error {
	if _, err := s.Meta(ctx, tenant, id); err != nil {
		return err
	}
	return s.creds.Delete(ctx, id)
}

// Retire is the D-357 mechanism applied to a standing privileged credential:
// flag it as a bootstrap credential if it is not one, then expire it as
// retired. The envelope is destroyed, the row stays, and any target that still
// used it would be Blocked (the executor refuses to retire while one does).
func (s *stepdownStores) Retire(ctx context.Context, tenant, ref string, now time.Time) (bool, error) {
	m, err := s.creds.Get(ctx, ref)
	if err != nil || normalizeTenant(m.Tenant) != normalizeTenant(tenant) {
		return false, stepdown.ErrNotFound
	}
	bs, ok := s.creds.(credentialBootstrapStore)
	if !ok {
		return false, errors.New("credential store cannot retire credentials")
	}
	if m.BootstrapState == BootstrapStateRetired || m.BootstrapState == BootstrapStateExpired {
		return false, nil
	}
	if !m.Bootstrap {
		if err := bs.SetBootstrap(ctx, ref, now, now.Add(time.Hour)); err != nil {
			return false, err
		}
		m, err = s.creds.Get(ctx, ref)
		if err != nil {
			return false, err
		}
	}
	exp := &BootstrapExpiry{Creds: s.creds, Targets: s.targets, Now: func() time.Time { return now }}
	_, changed, err := exp.Retire(ctx, m, BootstrapStateRetired)
	return changed, err
}

// ---- hosts ----

type stepdownSession struct {
	privexec.Executor
	closer func() error
}

func (s stepdownSession) Close() error { return s.closer() }

func (s *stepdownStores) open(ctx context.Context, tenant string, t ManagedTarget, credRef string, elevate bool) (stepdown.Session, error) {
	if _, err := s.Meta(ctx, tenant, credRef); err != nil {
		return nil, err
	}
	raw, err := s.creds.Resolve(ctx, credRef)
	if err != nil {
		return nil, errors.New("credential cannot be read")
	}
	defer zeroize(raw)
	var p sshCredentialPayload
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, errors.New("credential is not the documented ssh_key shape")
	}
	signer, credKey, err := p.parse()
	if err != nil {
		return nil, errors.New("credential is not usable")
	}
	pinned := pinnedHostKeyFor(t, credKey)
	port := p.Port
	if port == 0 {
		port = 22
	}
	dial := s.dial
	if dial == nil {
		dial = liveSSHDial
	}
	exec, closeConn, err := dial(ctx, agentinstall.SSHTarget{Host: t.Host, Port: port, User: p.User, Signer: signer,
		HostKeyCallback: agentinstall.PinnedHostKeyCallback(pinned), HostKeyAlgorithms: hostKeyAlgorithmsFor(pinned), DialTimeout: 10 * time.Second})
	if err != nil {
		return nil, fmt.Errorf("ssh connect failed")
	}
	if !elevate {
		return stepdownSession{Executor: exec, closer: closeConn}, nil
	}
	wrapped, end, err := p.elevate(exec)
	if err != nil {
		_ = closeConn() // best-effort close on the error path; the original error is returned
		return nil, errors.New("privilege settings of the credential are invalid")
	}
	return stepdownSession{Executor: wrapped, closer: func() error { end(); return closeConn() }}, nil
}

func (s *stepdownStores) Privileged(ctx context.Context, tenant, targetID string) (stepdown.Session, error) {
	t, err := s.targets.Get(ctx, targetID)
	if err != nil || normalizeTenant(t.Tenant) != normalizeTenant(tenant) || strings.TrimSpace(t.CredentialRef) == "" {
		return nil, stepdown.ErrNotFound
	}
	return s.open(ctx, tenant, t, t.CredentialRef, true)
}

func (s *stepdownStores) Narrow(ctx context.Context, tenant, targetID, credRef string) (stepdown.Session, error) {
	t, err := s.targets.Get(ctx, targetID)
	if err != nil || normalizeTenant(t.Tenant) != normalizeTenant(tenant) {
		return nil, stepdown.ErrNotFound
	}
	return s.open(ctx, tenant, t, credRef, false)
}
