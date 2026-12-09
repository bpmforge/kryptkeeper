// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotatelive_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"kryptkeeper/internal/bootstrap"
	"kryptkeeper/internal/cryptoact"
	"kryptkeeper/internal/privexec"
	"kryptkeeper/internal/stepdown"
)

const (
	privRef   = "cred-priv"
	sdTarget  = "tgt-sd"
	keyPath   = "/etc/nginx/ssl/site.key"
	certPath  = "/etc/nginx/ssl/site.crt"
	helperBin = privexec.DefaultHelperPath
)

type sdLab struct {
	t       *testing.T
	d       distro
	rig     *rig
	tg      *target
	b       *bootstrap.StepdownBackends
	apply   *stepdown.Apply
	obs     *stepdown.Observer
	retire  *stepdown.Retire
	admin   keypair
	account string
	narrow  string
	svcUID  int
	mu      sync.Mutex
	audit   []string
	planSHA string
}

func newSDLab(t *testing.T, d distro) *sdLab {
	t.Helper()
	tg := startTarget(t, d)
	l := &sdLab{t: t, d: d, tg: tg, rig: newRig(t), admin: newKey(t)}
	t.Cleanup(tg.stop)
	l.b = bootstrap.NewStepdownBackends(l.rig.db, false)
	if l.b == nil {
		t.Fatal("step-down stores did not open")
	}
	uid, err := strconv.Atoi(tg.must("id -u " + d.svc))
	if err != nil {
		t.Fatal(err)
	}
	l.svcUID = uid
	tg.putAuthorizedKeys("opsadmin", l.admin.line+"\n")
	l.rig.addCredential(privRef, "ssh_key", map[string]any{
		"private_key_pem": l.admin.pem, "host_public_key": tg.hostPin, "user": "opsadmin", "port": tg.port, "sudo_mode": "nopasswd",
	})
	name := "lab-" + d.name
	l.rig.addTarget(sdTarget, name, "127.0.0.1", privRef, tg.hostPin)
	l.account = "kk-" + name
	l.narrow = stepdown.NarrowID(tenant, sdTarget, l.account)

	// The plan is the production calculator's, over a graph that says what a
	// scan of this host would have recorded.
	uidp := l.svcUID
	g := bootstrap.AccessGraph{Tenant: tenant, Accounts: []bootstrap.AccessAccount{{
		CredentialID: privRef, Name: privRef, Type: "ssh_key", Tenant: tenant, Source: "local", Privileged: true,
		Hosts: []bootstrap.AccessHost{{
			TargetID: sdTarget, TargetName: name, Host: "127.0.0.1", Platform: bootstrap.AccessPlatformLinux,
			PrivilegeClass: privexec.ClassSudoAll, PrivilegeMode: "nopasswd", InstallMode: "ssh", ServerType: "nginx",
			Items: []bootstrap.AccessItem{
				{Type: "file", ID: "f-key", Label: "site key", Path: keyPath, Mode: "0600", ServiceName: "nginx", ServiceUID: &uidp},
				{Type: "file", ID: "f-crt", Label: "site cert", Path: certPath, Mode: "0644", ServiceName: "nginx"},
			},
		}},
	}}}
	plan := bootstrap.ComputePrivilegePlan(g, nil, l.rig.clk.now())
	rec, err := bootstrap.NewPrivilegePlanStore(l.rig.db, false).Create(context.Background(), tenant, "live-proof", plan)
	if err != nil {
		t.Fatal(err)
	}
	l.planSHA = rec.SHA256
	audit := func(_ context.Context, ten, action, res, detail string) {
		l.mu.Lock()
		l.audit = append(l.audit, action+" "+res+" "+detail)
		l.mu.Unlock()
	}
	l.apply = &stepdown.Apply{Plans: l.b.Plans, Targets: l.b.Targets, Creds: l.b.Creds, Hosts: l.b.Hosts, Version: l.rig.vers, Audit: audit, Window: 48 * time.Hour, Now: l.rig.clk.now}
	l.obs = &stepdown.Observer{Runs: l.rig.runs, Targets: l.b.Targets, Creds: l.b.Creds, Version: l.rig.vers, Marks: stepdown.NewMarkStore(l.rig.db, false), Apply: l.apply, Audit: audit, Now: l.rig.clk.now}
	l.retire = &stepdown.Retire{Targets: l.b.Targets, Creds: l.b.Creds, Observer: l.obs, Audit: audit, Now: l.rig.clk.now}
	return l
}

func (l *sdLab) auditText() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Join(l.audit, "\n")
}

func (l *sdLab) scenario() (*scenario, error) {
	plan, err := l.apply.Plan(context.Background(), cryptoact.PlanRequest{Tenant: tenant, SourceID: sdTarget, ResourceID: sdTarget})
	if err != nil {
		return nil, err
	}
	return &scenario{act: l.apply, rig: l.rig, plan: plan, invariant: func(string) {}}, nil
}

// credRef is what the target row points at now.
func (l *sdLab) credRef() string {
	t, err := l.b.Targets.Get(context.Background(), tenant, sdTarget)
	if err != nil {
		l.t.Fatal(err)
	}
	return t.CredentialRef
}

// narrowSigner reads the narrow account's key out of the credential store.
func (l *sdLab) narrowSigner() (ssh.Signer, error) {
	var env string
	if err := l.rig.db.QueryRow(`SELECT envelope FROM outbound_credentials WHERE id = ?`, l.narrow).Scan(&env); err != nil {
		return nil, err
	}
	plain, err := l.rig.sealer.Open(env)
	if err != nil {
		return nil, err
	}
	var p struct {
		Key string `json:"private_key_pem"`
	}
	if err := json.Unmarshal(plain, &p); err != nil {
		return nil, err
	}
	return ssh.ParsePrivateKey([]byte(p.Key))
}

func (l *sdLab) narrowRun(cmdline string) (string, error) {
	s, err := l.narrowSigner()
	if err != nil {
		return "", err
	}
	return l.tg.runAs(l.account, s, cmdline)
}

// hostLeftovers lists what a step-down left on the host. Empty means the host
// is as it started (and the bootstrap account is untouched).
func (l *sdLab) hostLeftovers() []string {
	g := l.tg
	var bad []string
	chk := func(cond bool, what string) {
		if cond {
			bad = append(bad, what)
		}
	}
	_, err := g.sh("getent passwd " + l.account)
	chk(err == nil, "account still exists")
	_, err = g.sh("test -e /home/" + l.account)
	chk(err == nil, "home directory left")
	_, err = g.sh("test -e " + helperBin)
	chk(err == nil, "helper left")
	_, err = g.sh("ls /etc/sudoers.d | grep -q kryptkeeper-")
	chk(err == nil, "sudoers drop-in or staging file left")
	out, _ := g.sh(fmt.Sprintf("getfacl -n -p -c %s | grep -c '^user:%d:'", keyPath, l.svcUID))
	chk(strings.TrimSpace(out) != "0", "ACL entry left on the key")
	_, err = g.sh("getent passwd opsadmin && test -f /etc/sudoers.d/90-opsadmin")
	chk(err != nil, "bootstrap account or its sudoers line is gone")
	ak, _ := g.readFile("/home/opsadmin/.ssh/authorized_keys")
	chk(ak != l.admin.line+"\n", "bootstrap account's authorized_keys changed")
	return bad
}

// narrowChecks is what the narrow account can and cannot do once stepped down.
func (l *sdLab) narrowChecks() (bool, string) {
	var notes []string
	ok := true
	var lastErr error
	step := func(name string, cond bool, note string) {
		if !cond {
			ok = false
			notes = append(notes, fmt.Sprintf("FAILED %s: %s (err %v)", name, note, lastErr))
		}
	}
	h := helperBin
	out, err := l.narrowRun("sudo -n -l")
	lastErr = err
	step("sudo -l lists only the helper", err == nil && strings.Contains(out, h) && !strings.Contains(out, "(ALL) NOPASSWD: ALL") && !strings.Contains(out, "(ALL : ALL) ALL"), strings.TrimSpace(out))
	_, err = l.narrowRun("sudo -n cat /etc/shadow")
	lastErr = err
	step("cat /etc/shadow through sudo refused", err != nil, "it ran")
	_, err = l.narrowRun("sudo -n id -u")
	lastErr = err
	step("an arbitrary command through sudo refused", err != nil, "it ran")
	out, err = l.narrowRun("sudo -n " + h + " stat " + certPath)
	lastErr = err
	step("discovery: helper stat", err == nil && strings.Contains(out, "regular file"), strings.TrimSpace(out))
	out, err = l.narrowRun("sudo -n " + h + " list /etc/nginx/ssl")
	lastErr = err
	step("discovery: helper list", err == nil && strings.Contains(out, "site.crt"), strings.TrimSpace(out))
	out, err = l.narrowRun("sudo -n " + h + " read-cert " + certPath)
	lastErr = err
	step("discovery: helper read-cert of the certificate", err == nil && strings.Contains(out, "BEGIN CERTIFICATE"), strings.TrimSpace(out))
	_, err = l.narrowRun("sudo -n " + h + " read-cert " + keyPath)
	lastErr = err
	step("read-cert of the private key refused", err != nil, "it ran")
	out, err = l.narrowRun("sudo -n " + h + " config-test nginx")
	lastErr = err
	step("config-test through the helper", err == nil && strings.Contains(out, "successful"), strings.TrimSpace(out))
	out, err = l.narrowRun("sudo -n " + h + " listeners")
	lastErr = err
	step("discovery: helper listeners", err == nil, strings.TrimSpace(out))
	if ok {
		return true, "sudo -l shows only the helper; shadow and an arbitrary command refused; stat, list, read-cert (certificate; the key refused), config-test and listeners work"
	}
	return false, strings.Join(notes, "; ")
}

// renewalLike runs a renewal's host operations through the real privexec
// helper executor over the narrow account's own login: back up, install a new
// certificate and key, config-test, restore, discard.
func (l *sdLab) renewalLike() (bool, string) {
	s, err := l.b.Hosts.Narrow(context.Background(), tenant, sdTarget, l.narrow)
	if err != nil {
		return false, "narrow login failed: " + err.Error()
	}
	defer s.Close()
	cfg := privexec.Config{Mode: privexec.ModeHelper, HelperSHA: privexec.HelperSHA256()}
	h, err := privexec.Wrap(s, cfg)
	if err != nil {
		return false, err.Error()
	}
	ctx := context.Background()
	before, err := h.ReadFile(certPath)
	if err != nil {
		return false, "read cert: " + err.Error()
	}
	bk, ok := h.(privexec.HostBackuper)
	if !ok {
		return false, "no HostBackuper"
	}
	if sup, err := bk.BackupFile(ctx, certPath); err != nil || !sup {
		return false, fmt.Sprintf("backup: %v %v", sup, err)
	}
	// The same certificate is installed again: the verbs and paths are under test, not the content.
	if err := h.WriteFile(certPath, before, 0o644); err != nil {
		return false, "install cert: " + err.Error()
	}
	if _, err := h.Run(ctx, "nginx", "-t"); err != nil {
		return false, "config-test after install: " + err.Error()
	}
	if err := bk.RestoreFile(ctx, certPath); err != nil {
		return false, "restore: " + err.Error()
	}
	if err := bk.DropBackup(ctx, certPath); err != nil {
		return false, "discard: " + err.Error()
	}
	after, err := h.ReadFile(certPath)
	if err != nil || string(after) != string(before) {
		return false, "certificate changed by the round trip"
	}
	return true, "backup, install, nginx -t, restore, discard and read-cert all ran through the helper"
}

func runStepdown(t *testing.T, d distro) {
	ctx := context.Background()
	// ---------------------------------------------------------------
	// SD01..SD05: dry run, apply, what it leaves, what the narrow account can do.
	l := newSDLab(t, d)
	// The service account cannot read the key before the grant.
	_, errBefore := l.tg.sh(fmt.Sprintf("su -s /bin/sh %s -c 'head -c 1 %s >/dev/null'", d.svc, keyPath))
	adminShadow, _ := l.tg.sh("getent shadow opsadmin")

	sc, err := l.scenario()
	if err != nil {
		check("SD01", "dry run (Plan) against the live host", d.name, false, "", err.Error())
		return
	}
	lo := l.hostLeftovers()
	steps := make([]string, 0, len(sc.plan.Steps))
	for _, s := range sc.plan.Steps {
		steps = append(steps, s.Call)
	}
	check("SD01", "dry run (Plan) reads the host through the privileged session and changes nothing: plan has "+strconv.Itoa(len(steps))+" steps (stage, account, helper, key, sudoers, one ACL grant, verify, switch)", d.name,
		len(lo) == 0 && len(steps) == 8, "host unchanged after Plan, 8 steps, plan hash bound", fmt.Sprintf("leftovers %v steps %v", lo, steps))

	run, f, err := sc.drive()
	done := err == nil && run.State == cryptoact.StateDone
	check("SD02", "apply: all 8 steps, narrow-account verify, switch; run done and the engine's Verify ok", d.name, done, fmt.Sprintf("%d step calls, run %s", f.calls, run.State), fmt.Sprintf("run %v err %v errs %v", run.State, err, f.errs))
	if !done {
		return
	}

	// What it left on the host.
	g := l.tg
	var facts []string
	bad := func(s string) { facts = append(facts, s) }
	pw, _ := g.sh("getent passwd " + l.account)
	if !strings.Contains(pw, ":"+stepdown.AccountMarker+":") {
		bad("account missing or not marked as Kryptkeeper's")
	}
	if out, _ := g.sh(fmt.Sprintf("sha256sum %s | cut -d' ' -f1", helperBin)); strings.TrimSpace(out) != strings.ToLower(privexec.HelperSHA256()) {
		bad("helper hash is not the pinned one")
	}
	if out, _ := g.sh(fmt.Sprintf("stat -c '%%U:%%G %%a' %s", helperBin)); strings.TrimSpace(out) != "root:root 755" {
		bad("helper is " + out)
	}
	if out, _ := g.sh(fmt.Sprintf("stat -c '%%U:%%G %%a' /etc/sudoers.d/kryptkeeper-%s", l.account)); strings.TrimSpace(out) != "root:root 440" {
		bad("sudoers drop-in is " + out)
	}
	if _, err := g.sh(fmt.Sprintf("visudo -cf /etc/sudoers.d/kryptkeeper-%s", l.account)); err != nil {
		bad("visudo refuses the drop-in")
	}
	home := strings.Split(pw, ":")
	homeDir := ""
	if len(home) > 5 {
		homeDir = home[5]
	}
	if out, _ := g.sh(fmt.Sprintf("stat -c '%%U %%a' %s/.ssh/authorized_keys", homeDir)); !strings.HasPrefix(strings.TrimSpace(out), l.account+" 600") {
		bad("authorized_keys is " + out)
	}
	acl, _ := g.sh(fmt.Sprintf("getfacl -n -p -c %s | grep '^user:%d:'", keyPath, l.svcUID))
	if strings.TrimSpace(acl) != fmt.Sprintf("user:%d:r--", l.svcUID) {
		bad("key ACL is " + acl)
	}
	// With an ACL, stat's group bits show the mask; the base entries are what count.
	if out, _ := g.sh("stat -c '%U:%G' " + keyPath); strings.TrimSpace(out) != "root:root" {
		bad("the key's owner changed: " + out)
	}
	if out, _ := g.sh("getfacl -p -c " + keyPath + " | grep -E '^(user|group|other)::' | tr '\\n' ' '"); strings.TrimSpace(out) != "user::rw- group::--- other::---" {
		bad("the key's base permissions changed: " + out)
	}
	_, errAfter := g.sh(fmt.Sprintf("su -s /bin/sh %s -c 'head -c 1 %s >/dev/null'", d.svc, keyPath))
	if errBefore == nil || errAfter != nil {
		bad(fmt.Sprintf("service account read of the key: before err=%v after err=%v", errBefore, errAfter))
	}
	if l.credRef() != l.narrow {
		bad("target credential reference is not the narrow one")
	}
	check("SD03", "apply: account created and marked, helper is the pinned file (root 0755), sudoers drop-in valid (root 0440), authorized_keys owned by the account 0600, key ACL gives the service account read (it could not before), no ownership change, target now references the narrow credential", d.name,
		len(facts) == 0, "all held", strings.Join(facts, "; "))

	ok, why := l.narrowChecks()
	check("SD04", "narrow account, own login, no pty: sudo allows only the helper; discovery (stat, list, read-cert, listeners) and config-test work; arbitrary sudo and the private key are refused", d.name, ok, why, why)

	ok, why = l.renewalLike()
	check("SD05", "renewal-like host operations through privexec helper mode over the narrow login: backup, install certificate, nginx -t, restore, discard, read-back identical", d.name, ok, why, why)

	ok, why = l.keyInstallRoundTrip()
	check("SD05b", "renewal-like key replacement through the helper over the narrow login (backup, install a new key file, restore): all verbs work; what happens to the service account's ACL entry is recorded", d.name, ok, why, why)

	// Observation: first real use fails -> switched back.
	states, _ := l.obs.States(ctx, tenant)
	observing := len(states) == 1 && states[0].State == stepdown.StateObserving
	_, retErr := l.retire.Plan(ctx, cryptoact.PlanRequest{Tenant: tenant, SourceID: privRef, ResourceID: privRef})
	refusedEarly := errors.Is(retErr, stepdown.ErrStillInUse) || errors.Is(retErr, stepdown.ErrNotVerified)
	check("SD06", "observation: right after the switch the host is 'observing' (window 48h in this run) and retire is refused while the target still uses the privileged credential or the narrow account is unproven", d.name, observing && refusedEarly,
		fmt.Sprintf("state observing, retire refused (%v)", retErr), fmt.Sprintf("states %+v retire err %v", states, retErr))

	// Renewal-like use with a deployment failure: switch back.
	if err := l.obs.RecordOutcome(ctx, tenant, sdTarget, false, l.rig.clk.now()); err != nil {
		check("SD07", "observation: first use fails -> switch back", d.name, false, "", err.Error())
	} else {
		states, _ = l.obs.States(ctx, tenant)
		okSwitch := l.credRef() == privRef && len(states) == 1 && states[0].State == stepdown.StateSwitchedBack
		adminOK := g.keyLogin("opsadmin", l.admin.signer)
		auditOK := strings.Contains(l.auditText(), "access.stepdown.switched_back "+sdTarget+" account="+l.account+" reason=first_use_failed")
		_, narrowStill := l.narrowSigner()
		_, retErr2 := l.retire.Plan(ctx, cryptoact.PlanRequest{Tenant: tenant, SourceID: privRef, ResourceID: privRef})
		// A second failure after the switch back changes nothing.
		again := l.obs.RecordOutcome(ctx, tenant, sdTarget, false, l.rig.clk.now())
		check("SD07", "observation: first use fails (simulated renewal failure) -> target switched back to the privileged credential, audit event with the reason, privileged login works, narrow credential kept, retire refused (not verified), a second failure is a no-op", d.name,
			okSwitch && adminOK && auditOK && narrowStill == nil && retErr2 != nil && again == nil, "switched back, privileged login works, retire refused", fmt.Sprintf("switch %v admin %v audit %v narrow-kept %v retire-refused %v again %v", okSwitch, adminOK, auditOK, narrowStill == nil, retErr2 != nil, again))
	}

	// Undo of the applied run restores the host.
	for _, st := range sc.plan.Undo {
		in := cryptoact.StepInput{Tenant: tenant, RunID: "undo", Plan: sc.plan, Step: st}
		if err := l.apply.Undo(ctx, in); err != nil {
			l.t.Logf("undo step %s: %v", st.Call, err)
		}
	}
	lo = l.hostLeftovers()
	_, narrowGone := l.narrowSigner()
	shadowNow, _ := g.sh("getent shadow opsadmin")
	check("SD08", "undo steps after a done run: account and home, helper, sudoers drop-in, key ACL, narrow key line all removed, the stored narrow credential deleted, the bootstrap account's passwd entry, sudoers line and key untouched", d.name,
		len(lo) == 0 && narrowGone != nil && shadowNow == adminShadow, "host clean", fmt.Sprintf("leftovers %v narrow-deleted %v", lo, narrowGone != nil))
}

// runStepdownVerified: success path and retire, container stopped during retire.
func runStepdownRetire(t *testing.T, d distro) {
	ctx := context.Background()
	l := newSDLab(t, d)
	adminShadowBefore, _ := l.tg.sh("getent shadow opsadmin")
	sc, err := l.scenario()
	if err != nil {
		check("SD09", "apply before retire", d.name, false, "", err.Error())
		return
	}
	if run, _, e := sc.drive(); e != nil || run.State != cryptoact.StateDone {
		check("SD09", "apply before retire", d.name, false, "", fmt.Sprintf("run %v %v", run.State, e))
		return
	}
	// A deployment with the narrow account succeeds.
	if err := l.obs.RecordOutcome(ctx, tenant, sdTarget, true, l.rig.clk.now()); err != nil {
		check("SD09", "observation: first use succeeds", d.name, false, "", err.Error())
		return
	}
	states, _ := l.obs.States(ctx, tenant)
	verified := len(states) == 1 && states[0].State == stepdown.StateVerified && l.credRef() == l.narrow && strings.Contains(l.auditText(), "access.stepdown.verified")
	check("SD09", "observation: first real use succeeds -> state 'verified', result recorded on the narrow credential, target stays on the narrow credential", d.name, verified, "verified", fmt.Sprintf("states %+v ref %s", states, l.credRef()))

	// A verified host stays verified; the window only matters for an unused one.
	l.rig.clk.add(72 * time.Hour)

	// Retire with the host stopped: Kryptkeeper must not need to contact it.
	rplan, err := l.retire.Plan(ctx, cryptoact.PlanRequest{Tenant: tenant, SourceID: privRef, ResourceID: privRef})
	if err != nil {
		check("SD10", "retire: plan after a verified step-down", d.name, false, "", err.Error())
		return
	}
	_, _ = pm("stop", "-t", "1", l.tg.name)
	rsc := &scenario{act: l.retire, rig: l.rig, plan: rplan, invariant: func(string) {}}
	run, _, err := rsc.drive()
	meta, merr := l.b.Creds.Meta(ctx, tenant, privRef)
	retired := err == nil && run.State == cryptoact.StateDone && merr == nil && (meta.BootstrapState == "retired" || meta.BootstrapState == "expired")
	var env string
	envErr := l.rig.db.QueryRow(`SELECT envelope FROM outbound_credentials WHERE id = ?`, privRef).Scan(&env)
	_, openErr := l.rig.sealer.Open(env)
	check("SD10", "retire with the target container STOPPED: run done and verified from stored rows only; the stored privileged copy is destroyed (envelope no longer opens); the row stays as retired", d.name,
		retired && envErr == nil && openErr != nil, "done while the host was down; stored copy destroyed", fmt.Sprintf("run %v err %v meta %+v openErr %v", run.State, err, meta, openErr))

	// Start the host again: the bootstrap account is exactly as before.
	if out, err := pm("start", l.tg.name); err != nil {
		check("SD11", "retire never disables the source account", d.name, false, "", out)
		return
	}
	out, _ := pm("port", l.tg.name, "22")
	if p, err := strconv.Atoi(out[strings.LastIndex(out, ":")+1:]); err == nil {
		l.tg.port = p
	}
	// The entrypoint makes new host keys on every start: re-read the pin until the login works.
	for i := 0; i < 60; i++ {
		if pub, err := l.tg.sh("cat /etc/ssh/ssh_host_ed25519_key.pub"); err == nil {
			if k, _, _, _, perr := ssh.ParseAuthorizedKey([]byte(pub)); perr == nil {
				l.tg.hostKey = k
			}
		}
		if l.tg.keyLogin("opsadmin", l.admin.signer) {
			break
		}
		time.Sleep(time.Second)
	}
	shadowAfter, _ := l.tg.sh("getent shadow opsadmin")
	ak, _ := l.tg.readFile("/home/opsadmin/.ssh/authorized_keys")
	sudoers, _ := l.tg.sh("cat /etc/sudoers.d/90-opsadmin")
	login := l.tg.keyLogin("opsadmin", l.admin.signer)
	check("SD11", "after retire the source account is untouched: same shadow entry (not locked or expired by Kryptkeeper), same authorized_keys, sudoers line present, and the old key still logs in on the host (the administrator, not Kryptkeeper, closes it)", d.name,
		shadowAfter == adminShadowBefore && ak == l.admin.line+"\n" && strings.Contains(sudoers, "NOPASSWD") && login, "bootstrap account unchanged and usable", fmt.Sprintf("shadow-same %v ak-same %v login %v", shadowAfter == adminShadowBefore, ak == l.admin.line+"\n", login))
	// Leak scan over the database after the whole path.
	dump := dumpDB(l.rig.db)
	bodyOf := func(p string) string {
		var b strings.Builder
		for _, ln := range strings.Split(p, "\n") {
			if ln != "" && !strings.HasPrefix(ln, "-----") {
				b.WriteString(ln)
			}
		}
		return b.String()
	}
	leak := strings.Contains(dump, bodyOf(l.admin.pem)[:40])
	check("SD12", "no private key of the bootstrap or the narrow account appears in any table or run record", d.name, !leak && !strings.Contains(l.auditText(), "PRIVATE KEY"), "database dump and audit clean", "a key is readable")
}

// injection scenarios: one thing removed from the host before the narrow verify.
type injection struct {
	id, what string
	script   func(l *sdLab) string
	// wantDone: the line is not needed by the narrow account, so the run completes.
	wantDone bool
}

func injections() []injection {
	return []injection{
		{id: "SD13", what: "sudoers drop-in removed", script: func(l *sdLab) string { return "rm -f /etc/sudoers.d/kryptkeeper-" + l.account }},
		{id: "SD14", what: "pinned helper removed", script: func(l *sdLab) string { return "rm -f " + helperBin }},
		{id: "SD15", what: "narrow key line removed from authorized_keys", script: func(l *sdLab) string {
			return fmt.Sprintf(": > /home/%s/.ssh/authorized_keys", l.account)
		}},
		{id: "SD16", what: "a planned file (the certificate) not present", script: func(l *sdLab) string { return "mv " + certPath + " " + certPath + ".moved" }},
		{id: "SD17", what: "the web server's configuration broken (helper config-test fails)", script: func(l *sdLab) string { return "echo 'garbage;' >> /etc/nginx/nginx.conf" }},
		{id: "SD18", what: "key ACL grant removed (control: the narrow account does not need it)", script: func(l *sdLab) string {
			return fmt.Sprintf("setfacl -x u:%d %s", l.svcUID, keyPath)
		}, wantDone: true},
	}
}

func runStepdownInjections(t *testing.T, d distro) {
	ctx := context.Background()
	for _, inj := range injections() {
		l := newSDLab(t, d)
		sc, err := l.scenario()
		if err != nil {
			check(inj.id, inj.what, d.name, false, "", err.Error())
			continue
		}
		sc.hook = func(f *faultAction) {
			f.beforeCall = func(n int, call string) {
				if call == "stepdown.verify.narrow" {
					if out, e := l.tg.sh(inj.script(l)); e != nil {
						t.Logf("injection %s: %v %s", inj.id, e, out)
					}
				}
			}
		}
		run, _, derr := sc.drive()
		if inj.wantDone {
			ok := derr == nil && run.State == cryptoact.StateDone && l.credRef() == l.narrow
			nok, why := l.narrowChecks()
			check(inj.id, "fail-injection: "+inj.what+": verify still passes and the step-down completes (this line is not needed for discovery, config-test or reads by the narrow account)", d.name, ok && nok,
				"run done; narrow account fully working without it", fmt.Sprintf("state %v err %v narrow %v %s", run.State, derr, nok, why))
			continue
		}
		lo := l.hostLeftovers()
		_, narrowGone := l.narrowSigner()
		ok := derr == nil && run.State == cryptoact.StateRolledBack && l.credRef() == privRef && len(lo) == 0 && narrowGone != nil
		states, _ := l.obs.States(ctx, tenant)
		check(inj.id, "fail-injection: "+inj.what+": narrow verify fails, nothing is switched (target still on the privileged credential), run rolled_back, host back to its start, narrow credential deleted, no step-down state recorded", d.name,
			ok && len(states) == 0, "rolled_back, ref unchanged, host clean", fmt.Sprintf("state %v err %v errClass %s ref %s leftovers %v narrow-deleted %v states %d", run.State, derr, run.ErrorClass, l.credRef(), lo, narrowGone != nil, len(states)))
	}
}

func runStepdownKills(t *testing.T, d distro) {
	allOK, detail := true, []string{}
	total := 8
	for k := 1; k <= total; k++ {
		l := newSDLab(t, d)
		sc, err := l.scenario()
		if err != nil {
			allOK = false
			detail = append(detail, fmt.Sprintf("k=%d plan %v", k, err))
			continue
		}
		var problems []string
		sc.invariant = func(where string) {
			ref := l.credRef()
			switch ref {
			case privRef:
				if !l.tg.keyLogin("opsadmin", l.admin.signer) {
					problems = append(problems, "privileged login fails "+where)
				}
			case l.narrow:
				s, e := l.narrowSigner()
				if e != nil || !l.tg.keyLogin(l.account, s) {
					problems = append(problems, "narrow login fails "+where)
				}
			default:
				problems = append(problems, "target points at "+ref)
			}
		}
		run, _, e := sc.killAt(k)
		lo := l.narrowOK()
		if e != nil || run.State != cryptoact.StateDone || len(problems) > 0 || !lo || l.credRef() != l.narrow {
			allOK = false
			detail = append(detail, fmt.Sprintf("k=%d state %v err %v problems %v narrow-ok %v", k, run.State, e, problems, lo))
		}
	}
	check("SD19", "apply: hub killed after each of the 8 steps (before the run recorded it); the target's credential reference logs in at every kill; a fresh worker resumes every run to done with the narrow account working", d.name, allOK, "8 of 8 kill points", strings.Join(detail, "; "))
}

func (l *sdLab) narrowOK() bool {
	ok, _ := l.narrowChecks()
	return ok
}

// keyInstallRoundTrip does what a renewal does to the key file through the
// helper, as the narrow account, and reports what happens to the ACL entry the
// plan granted the service account.
func (l *sdLab) keyInstallRoundTrip() (bool, string) {
	count := func() string {
		out, _ := l.tg.sh(fmt.Sprintf("getfacl -n -p -c %s | grep -c '^user:%d:'", keyPath, l.svcUID))
		return strings.TrimSpace(out)
	}
	run := func(c string) error {
		out, err := l.narrowRun(c)
		if err != nil {
			return fmt.Errorf("%s: %v: %s", c, err, strings.TrimSpace(out))
		}
		return nil
	}
	n0 := count()
	h := "sudo -n " + helperBin
	if err := run(h + " backup " + keyPath); err != nil {
		return false, err.Error()
	}
	if err := run("openssl ecparam -genkey -name prime256v1 -noout -out /tmp/kk-new.key && chmod 600 /tmp/kk-new.key"); err != nil {
		return false, err.Error()
	}
	if err := run(h + " install /tmp/kk-new.key " + keyPath + " 0600"); err != nil {
		return false, err.Error()
	}
	_ = run("rm -f /tmp/kk-new.key")
	n1 := count()
	svcRead := func() bool {
		_, err := l.tg.sh(fmt.Sprintf("su -s /bin/sh %s -c 'head -c 1 %s >/dev/null'", l.d.svc, keyPath))
		return err == nil
	}
	r1 := svcRead()
	if err := run(h + " restore " + keyPath); err != nil {
		return false, err.Error()
	}
	n2 := count()
	r2 := svcRead()
	if err := run(h + " config-test nginx"); err != nil {
		return false, "after restore: " + err.Error()
	}
	return true, fmt.Sprintf("ACL entries on the key: before %s, after install %s (service account can read: %t), after restore %s (service account can read: %t)", n0, n1, r1, n2, r2)
}

// runStepdownElapsed checks that a window with no renewal or deployment does
// not end observation: the host awaits its first use, and a late success
// verifies it and opens retire.
func runStepdownElapsed(t *testing.T, d distro) {
	ctx := context.Background()
	l := newSDLab(t, d)
	sc, err := l.scenario()
	if err != nil {
		check("SD20", "apply before an unused window", d.name, false, "", err.Error())
		return
	}
	if run, _, e := sc.drive(); e != nil || run.State != cryptoact.StateDone {
		check("SD20", "apply before an unused window", d.name, false, "", fmt.Sprintf("run %v %v", run.State, e))
		return
	}
	l.rig.clk.add(stepdown.DefaultObserveWindow + time.Hour)
	before, _ := l.obs.States(ctx, tenant)
	oerr := l.obs.RecordOutcome(ctx, tenant, sdTarget, true, l.rig.clk.now())
	after, _ := l.obs.States(ctx, tenant)
	_, rerr := l.retire.Plan(ctx, cryptoact.PlanRequest{Tenant: tenant, SourceID: privRef, ResourceID: privRef})
	ok := len(before) == 1 && before[0].State == stepdown.StateObserving && before[0].AwaitingFirstUse && oerr == nil &&
		len(after) == 1 && after[0].State == stepdown.StateVerified && !after[0].AwaitingFirstUse && rerr == nil && l.credRef() == l.narrow
	check("SD20", "no renewal or deployment inside the window (clock moved past it): state observing, awaiting first use; a later success verifies the host, retire can be planned, target stays on the narrow credential", d.name, ok, "late first use counted", fmt.Sprintf("before %+v after %+v record %v retire %v", before, after, oerr, rerr))
}
