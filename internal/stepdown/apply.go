// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"strconv"
	"strings"
	"time"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/privexec"
)

// Step calls of access.stepdown.apply. The run records them by number.
const (
	callStage   = "stepdown.credential.stage"
	callAccount = "stepdown.account.create"
	callHelper  = "stepdown.helper.install"
	callKey     = "stepdown.key.install"
	callSudoers = "stepdown.sudoers.install"
	callACL     = "stepdown.acl.grant"
	callVerify  = "stepdown.verify.narrow"
	callSwitch  = "stepdown.credential.switch"

	undoStage   = "stepdown.credential.unstage"
	undoAccount = "stepdown.account.remove"
	undoHelper  = "stepdown.helper.remove"
	undoKey     = "stepdown.key.remove"
	undoSudoers = "stepdown.sudoers.remove"
	undoACL     = "stepdown.acl.restore"
	undoSwitch  = "stepdown.credential.switch_back"
)

// Apply is the access.stepdown.apply action.
type Apply struct {
	Plans   Plans
	Targets Targets
	Creds   Credentials
	Hosts   Hosts
	Version Versions
	Audit   Audit
	// Window is the observation window; zero means DefaultObserveWindow.
	Window time.Duration
	// WindowSetting, when set, is read at plan time and wins over Window, so a
	// changed actions.observation_window_days applies without a restart.
	WindowSetting func(ctx context.Context) time.Duration
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

func (a *Apply) Type() string           { return TypeApply }
func (a *Apply) Class() cryptoact.Class { return cryptoact.ClassB }

// Preview is true: step-down has run on containers, not on a Linux VM
// (docs/release/PREVIEW_REGISTER.md).
func (a *Apply) Preview() bool { return true }

func (a *Apply) now() time.Time {
	if a.Now != nil {
		return a.Now().UTC()
	}
	return time.Now().UTC()
}

func (a *Apply) window(ctx context.Context) time.Duration {
	if a.WindowSetting != nil {
		if d := a.WindowSetting(ctx); d > 0 {
			return d
		}
	}
	if a.Window > 0 {
		return a.Window
	}
	return DefaultObserveWindow
}

func (a *Apply) ready() error {
	if a.Plans == nil || a.Targets == nil || a.Creds == nil || a.Hosts == nil {
		return ErrNotConfigured
	}
	return nil
}

func b2s(b bool) string { return strconv.FormatBool(b) }

func isSuper(class string) bool {
	switch class {
	case privexec.ClassRoot, privexec.ClassSudoAll, privexec.ClassSudoBroad, "admin":
		return true
	}
	return false
}

// scrub keeps a host or store error out of the plan and the run record: the
// cause is a class, not text that might echo a path or a value.
func scrub(what string, err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, cryptoact.ErrPrecondition), errors.Is(err, ErrNotReady), errors.Is(err, ErrNotSupported),
		errors.Is(err, ErrPlanChanged), errors.Is(err, ErrPlanNotFound), errors.Is(err, ErrPlanIntegrity),
		errors.Is(err, ErrPlanSuperseded), errors.Is(err, ErrUnsupportedLine), errors.Is(err, ErrChown),
		errors.Is(err, ErrNothingToDo), errors.Is(err, ErrNotFound), errors.Is(err, ErrVerifyFailed),
		errors.Is(err, ErrNotConfigured), errors.Is(err, ErrForeignAccount), errors.Is(err, ErrNotVerified),
		errors.Is(err, ErrStillInUse):
		return err
	}
	return fmt.Errorf("step-down %s failed", what)
}

func precond(format string, args ...any) error {
	return fmt.Errorf("%w: %s", cryptoact.ErrPrecondition, fmt.Sprintf(format, args...))
}

// prepared is everything Plan and Execute derive from the stored plan.
type prepared struct {
	tenant   string
	target   Target
	snap     Snapshot
	lines    Lines
	narrowID string
}

// load reads the target and the plan snapshot. sha "" means the newest
// snapshot (a dry run); otherwise the snapshot named by the hash.
func (a *Apply) load(ctx context.Context, tenant, targetID, sha string) (prepared, error) {
	t, err := a.Targets.Get(ctx, tenant, targetID)
	if err != nil {
		return prepared{}, scrub("target lookup", err)
	}
	var snap Snapshot
	if sha == "" {
		snap, err = a.Plans.Latest(ctx, tenant, targetID)
	} else {
		snap, err = a.Plans.BySHA(ctx, tenant, sha, targetID)
	}
	if err != nil {
		return prepared{}, scrub("plan lookup", err)
	}
	l, err := ParseHost(snap.Host)
	if err != nil {
		return prepared{}, err
	}
	if snap.Host.TargetID != targetID {
		return prepared{}, ErrPlanChanged
	}
	return prepared{tenant: tenant, target: t, snap: snap, lines: l, narrowID: NarrowID(tenant, targetID, l.Account)}, nil
}

func baseParams(p prepared, previous string) map[string]string {
	return map[string]string{
		"tenant": p.tenant, "account": p.lines.Account, "narrow_ref": p.narrowID, "previous_ref": previous,
		"plan_sha256": p.snap.SHA256, "lines_digest": p.lines.Digest,
	}
}

func withParams(base map[string]string, kv ...string) map[string]string {
	m := maps.Clone(base)
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

// Plan is the read-only dry run: it checks the host is ready, reads what is on
// it now through the privileged session and freezes the steps, the undo and the
// observation window.
func (a *Apply) Plan(ctx context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	if err := a.ready(); err != nil {
		return cryptoact.Plan{}, err
	}
	if req.Tenant == "" || req.ResourceID == "" {
		return cryptoact.Plan{}, fmt.Errorf("%w: tenant and target are required", cryptoact.ErrInvalidPlan)
	}
	p, err := a.load(ctx, req.Tenant, req.ResourceID, "")
	if err != nil {
		return cryptoact.Plan{}, err
	}
	if !p.snap.Newest {
		return cryptoact.Plan{}, ErrPlanSuperseded
	}
	now := a.now()
	t := p.target
	switch {
	case t.CredentialRef == "":
		return cryptoact.Plan{}, fmt.Errorf("%w: the target has no credential", ErrNotReady)
	case t.CredentialRef == p.narrowID:
		return cryptoact.Plan{}, ErrNothingToDo
	case t.Blocked:
		return cryptoact.Plan{}, fmt.Errorf("%w: the target is blocked", ErrNotReady)
	case p.snap.Host.CurrentCredentialID != t.CredentialRef:
		return cryptoact.Plan{}, fmt.Errorf("%w: the target's credential changed since the plan", ErrPlanChanged)
	case t.LastScanAt.IsZero() || now.Sub(t.LastScanAt) > DefaultScanFreshness:
		return cryptoact.Plan{}, fmt.Errorf("%w: the last scan of the host is stale; scan it first", ErrNotReady)
	}
	meta, err := a.Creds.Meta(ctx, req.Tenant, t.CredentialRef)
	if err != nil {
		return cryptoact.Plan{}, scrub("credential lookup", err)
	}
	if !meta.Local {
		return cryptoact.Plan{}, fmt.Errorf("%w: the credential is held by an external manager", ErrNotSupported)
	}
	// The class the plan was made from; a target row carries a mode, not a class.
	class := p.snap.Host.CurrentClass
	if !meta.Bootstrap && !meta.Privileged && !isSuper(class) {
		return cryptoact.Plan{}, fmt.Errorf("%w: the credential is not a broad or standing super-admin account", ErrNotReady)
	}

	s, err := a.Hosts.Privileged(ctx, req.Tenant, t.ID)
	if err != nil {
		return cryptoact.Plan{}, scrub("connect", err)
	}
	defer s.Close()
	if err := requireRoot(ctx, s); err != nil {
		return cryptoact.Plan{}, err
	}
	ac, err := lookupAccount(ctx, s, p.lines.Account)
	if err != nil {
		return cryptoact.Plan{}, scrub("read account", err)
	}
	helperPresent, helperPinned, err := helperState(ctx, s)
	if err != nil {
		return cryptoact.Plan{}, scrub("read helper", err)
	}
	if helperPresent && !helperPinned {
		return cryptoact.Plan{}, precond("a file at the helper path is not the pinned helper; remove it by hand")
	}
	drop, dropOK, err := readIfExists(s, p.lines.SudoersFile)
	if err != nil {
		return cryptoact.Plan{}, scrub("read sudoers", err)
	}
	if dropOK && string(drop) != p.lines.SudoersText {
		return cryptoact.Plan{}, precond("a sudoers drop-in for the account exists and is not Kryptkeeper's")
	}

	sshDir, authFile := false, false
	if ac.exists && homeUsable(ac.home) {
		sshDir, authFile = s.Exists(ac.home+"/.ssh"), s.Exists(ac.home+"/.ssh/authorized_keys")
	}
	base := baseParams(p, t.CredentialRef)
	before := map[string]string{
		"credential_ref": t.CredentialRef, "privilege_class": class, "account_exists": b2s(ac.exists),
		"helper_present": b2s(helperPresent), "sudoers_present": b2s(dropOK),
	}
	after := map[string]string{
		"credential_ref": p.narrowID, "privilege_class": classHelper, "account": p.lines.Account,
		"plan_sha256": p.snap.SHA256,
	}
	var steps []cryptoact.PlannedStep
	add := func(call string, extra map[string]string, pre map[string]string) {
		steps = append(steps, cryptoact.PlannedStep{
			N: len(steps) + 1, Call: call, Target: t.ID, Params: withParams(base), Precondition: pre, Expect: extra,
		})
	}
	setP := func(i int, kv ...string) { steps[i].Params = withParams(steps[i].Params, kv...) }

	add(callStage, map[string]string{"narrow_credential": "present"}, map[string]string{"narrow_credential": "absent_or_ours"})
	add(callAccount, map[string]string{"account_exists": "true"}, map[string]string{"account_exists": b2s(ac.exists), "account_ours": b2s(ac.ours())})
	add(callHelper, map[string]string{"helper": "pinned"}, map[string]string{"helper_present": b2s(helperPresent)})
	add(callKey, map[string]string{"key": "installed"}, map[string]string{"key": "absent_or_ours"})
	add(callSudoers, map[string]string{"sudoers": "installed"}, map[string]string{"sudoers_present": b2s(dropOK)})
	priors := make([]string, len(p.lines.ACLs))
	for i, acl := range p.lines.ACLs {
		prior, err := aclPerm(ctx, s, acl.UID, acl.Path)
		if err != nil {
			return cryptoact.Plan{}, scrub("read ACL", err)
		}
		priors[i] = prior
		add(callACL, map[string]string{"acl": "r--"}, map[string]string{"acl": prior})
		setP(len(steps)-1, "acl_index", strconv.Itoa(i), "acl_uid", strconv.Itoa(acl.UID), "acl_path", acl.Path, "acl_prior", prior)
	}
	add(callVerify, map[string]string{"privilege_class": classHelper}, map[string]string{"credential_ref": t.CredentialRef})
	add(callSwitch, map[string]string{"credential_ref": p.narrowID}, map[string]string{"credential_ref": t.CredentialRef})
	window := a.window(ctx)
	setP(len(steps)-1, "observe_hours", strconv.Itoa(int(window/time.Hour)))

	// Undo runs front to back and every entry is safe when its step never ran,
	// so it is the forward steps turned around.
	var undo []cryptoact.PlannedStep
	addU := func(call string, kv ...string) {
		undo = append(undo, cryptoact.PlannedStep{N: len(undo) + 1, Call: call, Target: t.ID, Params: withParams(base, kv...)})
	}
	addU(undoSwitch)
	for i := len(p.lines.ACLs) - 1; i >= 0; i-- {
		acl := p.lines.ACLs[i]
		addU(undoACL, "acl_index", strconv.Itoa(i), "acl_uid", strconv.Itoa(acl.UID), "acl_path", acl.Path, "acl_prior", priors[i])
	}
	addU(undoSudoers, "sudoers_present", b2s(dropOK))
	addU(undoKey, "ssh_dir_present", b2s(sshDir), "authkeys_present", b2s(authFile))
	addU(undoHelper, "helper_present", b2s(helperPresent))
	addU(undoAccount, "account_exists", b2s(ac.exists))
	addU(undoStage)

	plan := cryptoact.Plan{
		ActionType: TypeApply, Class: cryptoact.ClassB,
		Resource: cryptoact.Resource{SourceID: firstNonEmpty(req.SourceID, t.ID), Kind: "linux_host", ID: t.ID},
		Before:   before, After: after, Steps: steps, Undo: undo,
		RetainUntil: now.Add(window).Format(cryptoact.TimeFormat),
		PlannedAt:   now.Format(cryptoact.TimeFormat),
	}
	if err := plan.Validate(); err != nil {
		return cryptoact.Plan{}, err
	}
	return plan, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// bind re-reads the stored plan snapshot the approved action plan names and
// refuses any difference in the lines (D-356): the hash binds what is applied.
func (a *Apply) bind(ctx context.Context, in cryptoact.StepInput) (prepared, error) {
	if err := a.ready(); err != nil {
		return prepared{}, err
	}
	prm := in.Step.Params
	if in.Step.Target != in.Plan.Resource.ID || prm["tenant"] != in.Tenant || prm["plan_sha256"] == "" {
		return prepared{}, ErrPlanChanged
	}
	p, err := a.load(ctx, in.Tenant, in.Plan.Resource.ID, prm["plan_sha256"])
	if err != nil {
		return prepared{}, err
	}
	if p.snap.SHA256 != prm["plan_sha256"] || p.lines.Digest != prm["lines_digest"] ||
		p.lines.Account != prm["account"] || p.narrowID != prm["narrow_ref"] || prm["previous_ref"] == "" {
		return prepared{}, ErrPlanChanged
	}
	// The credential the step would go back to is the one the stored plan was
	// made for, never another credential and never the narrow one itself.
	if prm["previous_ref"] != p.snap.Host.CurrentCredentialID || prm["previous_ref"] == p.narrowID {
		return prepared{}, ErrPlanChanged
	}
	return p, nil
}

// Execute carries out one planned step. A step that finds its own result
// already in place succeeds, so a run resumed after a crash does not fail on
// work it already did.
func (a *Apply) Execute(ctx context.Context, in cryptoact.StepInput) error {
	p, err := a.bind(ctx, in)
	if err != nil {
		return err
	}
	prm := in.Step.Params
	// Every forward step re-reads the target: a target that became Blocked
	// since the run was approved is not acted on (undo steps are exempt, they
	// are the way back).
	if p.target.Blocked {
		return precond("the target is Blocked")
	}
	switch in.Step.Call {
	case callStage:
		return a.stage(ctx, p, prm["previous_ref"])
	case callSwitch:
		return a.switchRef(ctx, p, prm["previous_ref"])
	case callVerify:
		if err := a.verifyNarrow(ctx, p); err != nil {
			a.recordResult(ctx, p, credversions.ResultVerifyFailed)
			return err
		}
		return nil
	}
	s, err := a.Hosts.Privileged(ctx, in.Tenant, in.Plan.Resource.ID)
	if err != nil {
		return scrub("connect", err)
	}
	defer s.Close()
	if err := requireRoot(ctx, s); err != nil {
		return err
	}
	switch in.Step.Call {
	case callAccount:
		return a.createAccount(ctx, s, p, in.Plan.Before["account_exists"] == "true")
	case callHelper:
		return a.installHelper(ctx, s)
	case callKey:
		return a.installKey(ctx, s, p)
	case callSudoers:
		return a.installSudoers(ctx, s, p)
	case callACL:
		acl, err := aclOf(p, prm)
		if err != nil {
			return err
		}
		return a.grantACL(ctx, s, acl, prm["acl_prior"])
	}
	return fmt.Errorf("%w: unknown step", cryptoact.ErrInvalidPlan)
}

func aclOf(p prepared, prm map[string]string) (ACL, error) {
	i, err := strconv.Atoi(prm["acl_index"])
	if err != nil || i < 0 || i >= len(p.lines.ACLs) {
		return ACL{}, ErrPlanChanged
	}
	acl := p.lines.ACLs[i]
	if prm["acl_uid"] != strconv.Itoa(acl.UID) || prm["acl_path"] != acl.Path {
		return ACL{}, ErrPlanChanged
	}
	return acl, nil
}

func (a *Apply) stage(ctx context.Context, p prepared, previous string) error {
	if _, err := a.Creds.Meta(ctx, p.tenant, previous); err != nil {
		return scrub("credential lookup", err)
	}
	return scrub("stage narrow credential",
		a.Creds.CreateNarrow(ctx, p.tenant, p.narrowID, "step-down: "+p.lines.Account+" on "+p.target.Name, previous, p.lines.Account))
}

func (a *Apply) createAccount(ctx context.Context, s Session, p prepared, existedAtPlan bool) error {
	ac, err := lookupAccount(ctx, s, p.lines.Account)
	if err != nil {
		return scrub("read account", err)
	}
	switch {
	case ac.ours():
		return nil
	case ac.exists && !existedAtPlan:
		return precond("the account appeared after the plan was made")
	case ac.exists:
		return nil // an existing account: only the plan's grants are added
	case existedAtPlan:
		return precond("the account was removed after the plan was made")
	}
	if _, err := s.Run(ctx, "useradd", "-m", "-c", AccountMarker, p.lines.Account); err != nil {
		return fmt.Errorf("step-down create account failed")
	}
	return nil
}

func (a *Apply) installHelper(ctx context.Context, s Session) error {
	present, pinned, err := helperState(ctx, s)
	if err != nil {
		return scrub("read helper", err)
	}
	if present {
		if !pinned {
			return precond("a file at the helper path is not the pinned helper")
		}
		return nil
	}
	if err := confirmAbsent(ctx, s, privexec.DefaultHelperPath); err != nil {
		return err
	}
	if err := s.WriteFile(privexec.DefaultHelperPath, []byte(privexec.HelperScript), 0o755); err != nil {
		return fmt.Errorf("step-down install helper failed")
	}
	if _, pinned, err = helperState(ctx, s); err != nil || !pinned {
		_, _ = s.Run(ctx, "rm", "-f", privexec.DefaultHelperPath) // best-effort cleanup of a staged file; the undo result is recorded separately
		return fmt.Errorf("%w: the installed helper does not match the pinned hash", ErrVerifyFailed)
	}
	return nil
}

func (a *Apply) keyPaths(ctx context.Context, s Session, p prepared) (dir, file string, ac acct, err error) {
	ac, err = lookupAccount(ctx, s, p.lines.Account)
	if err != nil {
		return "", "", ac, scrub("read account", err)
	}
	if !ac.exists || !homeUsable(ac.home) {
		return "", "", ac, nil
	}
	return ac.home + "/.ssh", ac.home + "/.ssh/authorized_keys", ac, nil
}

func (a *Apply) installKey(ctx context.Context, s Session, p prepared) error {
	dir, file, ac, err := a.keyPaths(ctx, s, p)
	if err != nil {
		return err
	}
	if !ac.exists || file == "" {
		return precond("the account or its home directory is missing")
	}
	pub, err := a.Creds.NarrowPublicKey(ctx, p.tenant, p.narrowID)
	if err != nil {
		return scrub("read narrow key", err)
	}
	// The new account's own directory, owned by it; nothing else is touched.
	if _, err := s.Run(ctx, "install", "-d", "-m", "0700", "-o", p.lines.Account, "-g", ac.group, dir); err != nil {
		return fmt.Errorf("step-down create ssh directory failed")
	}
	if err := addKey(ctx, s, ac, file, pub); err != nil {
		return scrub("install key", err)
	}
	return nil
}

func (a *Apply) installSudoers(ctx context.Context, s Session, p prepared) error {
	cur, ok, err := readIfExists(s, p.lines.SudoersFile)
	if err != nil {
		return scrub("read sudoers", err)
	}
	if ok {
		if string(cur) != p.lines.SudoersText {
			return precond("a sudoers drop-in for the account exists and is not Kryptkeeper's")
		}
		return nil
	}
	if err := confirmAbsent(ctx, s, p.lines.SudoersFile); err != nil {
		return err
	}
	tmp := sudoersDir + "/.kryptkeeper-" + p.lines.Account + ".tmp"
	if err := s.WriteFile(tmp, []byte(p.lines.SudoersText), 0o440); err != nil {
		return fmt.Errorf("step-down write sudoers failed")
	}
	if _, err := s.Run(ctx, "visudo", "-cf", tmp); err != nil {
		_, _ = s.Run(ctx, "rm", "-f", tmp) // best-effort cleanup of a staged file
		return fmt.Errorf("%w: visudo refused the drop-in", ErrVerifyFailed)
	}
	if _, err := s.Run(ctx, "mv", tmp, p.lines.SudoersFile); err != nil {
		_, _ = s.Run(ctx, "rm", "-f", tmp) // best-effort cleanup of a staged file
		return fmt.Errorf("step-down place sudoers failed")
	}
	return nil
}

// wantPerm is prior with read added: the grant never takes a permission away.
func wantPerm(prior string) string {
	if !validPerm(prior) {
		return "r--"
	}
	return "r" + prior[1:]
}

func permArg(p string) string { return strings.ReplaceAll(p, "-", "") }

func (a *Apply) grantACL(ctx context.Context, s Session, acl ACL, prior string) error {
	cur, err := aclPerm(ctx, s, acl.UID, acl.Path)
	if err != nil {
		return scrub("read ACL", err)
	}
	if validPerm(cur) && cur[0] == 'r' {
		return nil // already readable: either our own grant (a resume) or the host's
	}
	if cur != prior {
		return precond("an ACL entry changed after the plan was made")
	}
	if _, err := s.Run(ctx, "setfacl", "-m", "u:"+strconv.Itoa(acl.UID)+":"+permArg(wantPerm(prior)), acl.Path); err != nil {
		return fmt.Errorf("step-down grant ACL failed")
	}
	return nil
}

func (a *Apply) switchRef(ctx context.Context, p prepared, previous string) error {
	t, err := a.Targets.Get(ctx, p.tenant, p.target.ID)
	if err != nil {
		return scrub("target lookup", err)
	}
	switch t.CredentialRef {
	case p.narrowID:
		return nil
	case previous:
	default:
		return precond("the target's credential changed during the run")
	}
	if _, err := a.Creds.Meta(ctx, p.tenant, p.narrowID); err != nil {
		return precond("the narrow credential is missing")
	}
	if err := a.Targets.SetCredentialRef(ctx, p.tenant, p.target.ID, p.narrowID); err != nil {
		return fmt.Errorf("step-down switch failed")
	}
	a.Audit.emit(ctx, p.tenant, "access.stepdown.switched", p.target.ID, "account="+p.lines.Account)
	return nil
}

func (a *Apply) recordResult(ctx context.Context, p prepared, r credversions.Result) {
	if a.Version == nil {
		return
	}
	// The row may not exist yet (a failure before stage); that is not an error here.
	_ = a.Version.RecordResult(ctx, p.tenant, p.narrowID, r) // bookkeeping only; the run result already carries the outcome
}

// Verify reads the host back: the reference is the narrow one and the narrow
// account, alone, still has the planned class and reach.
func (a *Apply) Verify(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	if err := a.ready(); err != nil {
		return cryptoact.VerifyResult{}, err
	}
	if len(plan.Steps) == 0 {
		return cryptoact.VerifyResult{}, cryptoact.ErrInvalidPlan
	}
	prm := plan.Steps[0].Params
	p, err := a.load(ctx, prm["tenant"], plan.Resource.ID, prm["plan_sha256"])
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	if p.lines.Digest != prm["lines_digest"] || p.narrowID != prm["narrow_ref"] {
		return cryptoact.VerifyResult{Mismatches: []string{"plan"}}, nil
	}
	var bad []string
	if p.target.CredentialRef != p.narrowID {
		bad = append(bad, "credential_ref")
	}
	if err := a.verifyNarrow(ctx, p); err != nil {
		bad = append(bad, "privilege_class")
	}
	return cryptoact.VerifyResult{OK: len(bad) == 0, Mismatches: bad}, nil
}

// UndoAllowed is asked before an undo run changes anything: the privileged
// credential the target would go back to must still exist and not be retired,
// or the switch back would leave the target with a credential nobody can use.
func (a *Apply) UndoAllowed(ctx context.Context, tenant string, plan cryptoact.Plan) error {
	if err := a.ready(); err != nil {
		return err
	}
	if len(plan.Steps) == 0 {
		return cryptoact.ErrInvalidPlan
	}
	m, err := a.Creds.Meta(ctx, tenant, plan.Steps[0].Params["previous_ref"])
	switch {
	case errors.Is(err, ErrNotFound):
		return fmt.Errorf("the privileged credential no longer exists")
	case err != nil:
		return scrub("credential lookup", err)
	case m.BootstrapState == "retired" || m.BootstrapState == "expired":
		return fmt.Errorf("the privileged credential was retired; there is nothing to go back to")
	}
	return nil
}

// VerifyReverted reads the target back after an undo run (cryptoact.ReversibleB):
// the target's credential reference is the privileged one again and the narrow
// credential this plan stored is gone. The plan is in the form of the run that
// was undone. The observation window may already have switched the reference
// back; that state passes as well.
func (a *Apply) VerifyReverted(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	if err := a.ready(); err != nil {
		return cryptoact.VerifyResult{}, err
	}
	if len(plan.Steps) == 0 {
		return cryptoact.VerifyResult{}, cryptoact.ErrInvalidPlan
	}
	prm := plan.Steps[0].Params
	t, err := a.Targets.Get(ctx, prm["tenant"], plan.Resource.ID)
	if err != nil {
		return cryptoact.VerifyResult{}, scrub("target lookup", err)
	}
	var bad []string
	if t.CredentialRef == "" || t.CredentialRef != prm["previous_ref"] {
		bad = append(bad, "credential_ref")
	}
	if _, err := a.Creds.Meta(ctx, prm["tenant"], prm["narrow_ref"]); err == nil {
		bad = append(bad, "narrow_credential")
	} else if !errors.Is(err, ErrNotFound) {
		return cryptoact.VerifyResult{}, scrub("credential lookup", err)
	}
	return cryptoact.VerifyResult{OK: len(bad) == 0, Mismatches: bad}, nil
}

// Undo carries out one planned undo step. It acts only on what a run of this
// plan could have added, and does nothing when that is not there.
func (a *Apply) Undo(ctx context.Context, in cryptoact.StepInput) error {
	p, err := a.bind(ctx, in)
	if err != nil {
		return err
	}
	prm := in.Step.Params
	switch in.Step.Call {
	case undoSwitch:
		return a.switchBack(ctx, p.tenant, p.target.ID, p.lines.Account, p.narrowID, prm["previous_ref"], false)
	case undoStage:
		t, err := a.Targets.Get(ctx, p.tenant, p.target.ID)
		if err != nil {
			return scrub("target lookup", err)
		}
		if t.CredentialRef == p.narrowID {
			return precond("the target still uses the narrow credential")
		}
		if err := a.Creds.Delete(ctx, p.tenant, p.narrowID); err != nil && !errors.Is(err, ErrNotFound) {
			return scrub("remove narrow credential", err)
		}
		return nil
	}
	s, err := a.Hosts.Privileged(ctx, in.Tenant, in.Plan.Resource.ID)
	if err != nil {
		return scrub("connect", err)
	}
	defer s.Close()
	switch in.Step.Call {
	case undoACL:
		acl, err := aclOf(p, prm)
		if err != nil {
			return err
		}
		return a.restoreACL(ctx, s, acl, prm["acl_prior"])
	case undoSudoers:
		return a.removeSudoers(ctx, s, p, prm["sudoers_present"] == "true")
	case undoKey:
		return a.removeKey(ctx, s, p, prm["ssh_dir_present"] == "true", prm["authkeys_present"] == "true")
	case undoHelper:
		return a.removeHelper(ctx, s, p, prm["helper_present"] == "true")
	case undoAccount:
		return a.removeAccount(ctx, s, p, prm["account_exists"] == "true")
	}
	return fmt.Errorf("%w: unknown undo step", cryptoact.ErrInvalidPlan)
}

func (a *Apply) restoreACL(ctx context.Context, s Session, acl ACL, prior string) error {
	cur, err := aclPerm(ctx, s, acl.UID, acl.Path)
	if err != nil {
		return nil // the file or the tool is gone; there is nothing of ours to restore
	}
	// Only an entry equal to what this plan would have written, and different
	// from what was there, is ours to put back.
	if cur != wantPerm(prior) || cur == prior {
		return nil
	}
	u := "u:" + strconv.Itoa(acl.UID)
	if prior == "none" {
		_, err = s.Run(ctx, "setfacl", "-x", u, acl.Path)
	} else {
		_, err = s.Run(ctx, "setfacl", "-m", u+":"+permArg(prior), acl.Path)
	}
	if err != nil {
		return fmt.Errorf("step-down restore ACL failed")
	}
	return nil
}

func (a *Apply) removeSudoers(ctx context.Context, s Session, p prepared, hadBefore bool) error {
	tmp := sudoersDir + "/.kryptkeeper-" + p.lines.Account + ".tmp"
	if _, err := s.Run(ctx, "rm", "-f", tmp); err != nil {
		return fmt.Errorf("step-down remove sudoers failed")
	}
	if hadBefore {
		return nil
	}
	cur, ok, err := readIfExists(s, p.lines.SudoersFile)
	if err != nil {
		return scrub("read sudoers", err)
	}
	if !ok || string(cur) != p.lines.SudoersText {
		return nil // absent, or not ours
	}
	if _, err := s.Run(ctx, "rm", "-f", p.lines.SudoersFile); err != nil {
		return fmt.Errorf("step-down remove sudoers failed")
	}
	return nil
}

func (a *Apply) removeKey(ctx context.Context, s Session, p prepared, dirBefore, fileBefore bool) error {
	dir, file, ac, err := a.keyPaths(ctx, s, p)
	if err != nil || !ac.exists || file == "" {
		return err
	}
	pub, err := a.Creds.NarrowPublicKey(ctx, p.tenant, p.narrowID)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return nil // never staged, so never installed
		}
		return scrub("read narrow key", err)
	}
	if err := dropKey(ctx, s, file, pub); err != nil {
		return scrub("remove key", err)
	}
	if _, err := s.Run(ctx, "rm", "-f", file+".kk-tmp"); err != nil {
		return fmt.Errorf("step-down remove staging file failed")
	}
	// Remove what this run created, and only if it is empty again.
	if !fileBefore {
		if cur, ok, err := readIfExists(s, file); err == nil && ok && strings.TrimSpace(string(cur)) == "" {
			if _, err := s.Run(ctx, "rm", "-f", file); err != nil {
				return fmt.Errorf("step-down remove key file failed")
			}
		}
	}
	if !dirBefore {
		_, _ = s.Run(ctx, "rmdir", dir) // refuses unless empty
	}
	return nil
}

func (a *Apply) removeHelper(ctx context.Context, s Session, p prepared, hadBefore bool) error {
	if hadBefore {
		return nil
	}
	present, pinned, err := helperState(ctx, s)
	if err != nil || !present || !pinned {
		return scrub("read helper", err)
	}
	// Another account's drop-in may rely on the same helper.
	others, err := otherDropIns(ctx, s, p.lines.Account)
	if err != nil || others > 0 {
		return scrub("list sudoers", err)
	}
	if _, err := s.Run(ctx, "rm", "-f", privexec.DefaultHelperPath); err != nil {
		return fmt.Errorf("step-down remove helper failed")
	}
	return nil
}

func (a *Apply) removeAccount(ctx context.Context, s Session, p prepared, existedAtPlan bool) error {
	if existedAtPlan {
		return nil // never an account Kryptkeeper did not create
	}
	ac, err := lookupAccount(ctx, s, p.lines.Account)
	if err != nil {
		return scrub("read account", err)
	}
	if !ac.ours() {
		return nil
	}
	if _, err := s.Run(ctx, "userdel", "-r", p.lines.Account); err != nil {
		return fmt.Errorf("step-down remove account failed")
	}
	return nil
}

// switchBack moves the target's reference back to the privileged credential.
// It is the undo of the switch and the observation window's automatic reversal.
func (a *Apply) switchBack(ctx context.Context, tenant, targetID, account, narrowID, previous string, observed bool) error {
	t, err := a.Targets.Get(ctx, tenant, targetID)
	if err != nil {
		return scrub("target lookup", err)
	}
	if t.CredentialRef != narrowID {
		return nil
	}
	// Never point the target at a credential that is gone or retired: the
	// narrow one, which was verified, stays rather than leaving the target with
	// nothing that logs in.
	m, err := a.Creds.Meta(ctx, tenant, previous)
	switch {
	case errors.Is(err, ErrNotFound):
		return precond("the privileged credential no longer exists")
	case err != nil:
		return scrub("credential lookup", err)
	case m.BootstrapState == "retired" || m.BootstrapState == "expired":
		return precond("the privileged credential was retired")
	}
	if err := a.Targets.SetCredentialRef(ctx, tenant, targetID, previous); err != nil {
		return fmt.Errorf("step-down switch back failed")
	}
	a.recordResult(ctx, prepared{tenant: tenant, narrowID: narrowID}, credversions.ResultRolledBack)
	detail := "account=" + account
	if observed {
		detail += " reason=first_use_failed"
	}
	a.Audit.emit(ctx, tenant, "access.stepdown.switched_back", targetID, detail)
	return nil
}
