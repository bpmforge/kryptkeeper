// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotatelive_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/credrotate"
	"kryptkeeper/internal/cryptoact"
)

const (
	roleToken = "kk-live-root-token"
	apRef     = "cred-approle"
	apRole    = "kk-role"
)

// The policy of docs/ops/actions/approle.md, verbatim except the role names.
const apPolicy = `
path "auth/approle/role/kk-role/secret-id" {
  capabilities = ["create", "update", "list"]
}
path "auth/approle/role/kk-role/secret-id/lookup" {
  capabilities = ["update"]
}
path "auth/approle/role/kk-role/secret-id-accessor/lookup" {
  capabilities = ["update"]
}
path "auth/approle/role/kk-role/secret-id-accessor/destroy" {
  capabilities = ["update"]
}
`

type vaultSrv struct {
	product, version, image, name string
	base                          string
	roleID                        string
}

func startVault(t *testing.T, product, image string) *vaultSrv {
	t.Helper()
	ctrMu.Lock()
	seq++
	name := fmt.Sprintf("kk-live-cr-%s-%d-%d", product, os.Getpid(), seq)
	ctrMu.Unlock()
	track(name)
	args := []string{"run", "-d", "--name", name, "--cap-add=IPC_LOCK", "-p", "127.0.0.1::8200", image, "server", "-dev", "-dev-root-token-id=" + roleToken, "-dev-listen-address=0.0.0.0:8200"}
	if out, err := pm(args...); err != nil {
		t.Fatalf("start %s: %v: %s", product, err, out)
	}
	out, err := pm("port", name, "8200")
	if err != nil {
		t.Fatalf("port: %v %s", err, out)
	}
	port, _ := strconv.Atoi(out[strings.LastIndex(out, ":")+1:])
	v := &vaultSrv{product: product, image: image, name: name, base: "http://127.0.0.1:" + strconv.Itoa(port)}
	deadline := time.Now().Add(60 * time.Second)
	for {
		st, body, _ := v.api("GET", "/v1/sys/health", "", nil)
		if st == 200 {
			var h struct {
				Version string `json:"version"`
			}
			_ = json.Unmarshal(body, &h)
			v.version = h.Version
			break
		}
		if time.Now().After(deadline) {
			logs, _ := pm("logs", name)
			t.Fatalf("%s never became healthy: %s", product, logs)
		}
		time.Sleep(time.Second)
	}
	must := func(method, path string, body any) {
		if st, b, err := v.api(method, path, roleToken, body); err != nil || st >= 300 {
			t.Fatalf("%s %s: %d %v %s", method, path, st, err, b)
		}
	}
	must("POST", "/v1/sys/auth/approle", map[string]any{"type": "approle"})
	must("PUT", "/v1/sys/policies/acl/kk-rot", map[string]any{"policy": apPolicy})
	must("POST", "/v1/auth/approle/role/"+apRole, map[string]any{"token_policies": "kk-rot", "secret_id_ttl": "24h", "token_ttl": "10m"})
	_, b, _ := v.api("GET", "/v1/auth/approle/role/"+apRole+"/role-id", roleToken, nil)
	var r struct {
		Data struct {
			RoleID string `json:"role_id"`
		} `json:"data"`
	}
	_ = json.Unmarshal(b, &r)
	v.roleID = r.Data.RoleID
	return v
}

func (v *vaultSrv) api(method, path, token string, body any) (int, []byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, v.base+path, rd)
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b, nil
}

// newSecretID creates a secret id as the operator (root token).
func (v *vaultSrv) newSecretID(t *testing.T) (id, accessor string) {
	st, b, err := v.api("POST", "/v1/auth/approle/role/"+apRole+"/secret-id", roleToken, map[string]any{})
	if err != nil || st != 200 {
		t.Fatalf("new secret id: %d %v %s", st, err, b)
	}
	var r struct {
		Data struct {
			ID  string `json:"secret_id"`
			Acc string `json:"secret_id_accessor"`
		} `json:"data"`
	}
	_ = json.Unmarshal(b, &r)
	return r.Data.ID, r.Data.Acc
}

// loginOK is the harness's own login.
func (v *vaultSrv) loginOK(secretID string) bool {
	st, _, err := v.api("POST", "/v1/auth/approle/login", "", map[string]string{"role_id": v.roleID, "secret_id": secretID})
	return err == nil && st == 200
}

func (v *vaultSrv) accessors() []string {
	st, b, _ := v.api("GET", "/v1/auth/approle/role/"+apRole+"/secret-id?list=true", roleToken, nil)
	if st != 200 {
		return nil
	}
	var r struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	_ = json.Unmarshal(b, &r)
	return r.Data.Keys
}

func (v *vaultSrv) tokenFor(secretID string) string {
	_, b, _ := v.api("POST", "/v1/auth/approle/login", "", map[string]string{"role_id": v.roleID, "secret_id": secretID})
	var r struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	_ = json.Unmarshal(b, &r)
	return r.Auth.Token
}

type apLab struct {
	rig      *rig
	v        *vaultSrv
	rot      *credrotate.Rotator
	act      *credrotate.Action
	oldID    string
	oldAcc   string
	problems []string
}

func newAPLab(t *testing.T, v *vaultSrv, withAccessor bool) *apLab {
	t.Helper()
	l := &apLab{rig: newRig(t), v: v}
	// Start from a clean role: the previous scenario's ids are removed.
	for _, acc := range v.accessors() {
		_, _, _ = v.api("POST", "/v1/auth/approle/role/"+apRole+"/secret-id-accessor/destroy", roleToken, map[string]string{"secret_id_accessor": acc})
	}
	l.oldID, l.oldAcc = v.newSecretID(t)
	p := map[string]any{"base_url": v.base, "role_name": apRole, "role_id": v.roleID, "secret_id": l.oldID, "mount": "approle", "namespace": ""}
	if withAccessor {
		p["secret_id_accessor"] = l.oldAcc
	}
	l.rig.addCredential(apRef, "api_token", p)
	l.rot = l.rig.rotator()
	l.act = credrotate.NewAction(l.rot)
	return l
}

func (l *apLab) problem(f string, a ...any) { l.problems = append(l.problems, fmt.Sprintf(f, a...)) }

func (l *apLab) curID() string { return flat(l.rig.payload(apRef))["secret_id"] }

func (l *apLab) scenario() *scenario {
	plan, err := planWith(l.act, apRef)
	if err != nil {
		l.rig.t.Fatalf("plan: %v", err)
	}
	return &scenario{act: l.act, rig: l.rig, plan: plan, invariant: func(where string) {
		if !l.v.loginOK(l.curID()) {
			l.problem("the current stored secret id does not log in %s", where)
		}
	}}
}

func runAppRole(t *testing.T, product string, v *vaultSrv) {
	d := product + " " + v.version
	// A run on the documented policy, with the accessor stored.
	l := newAPLab(t, v, true)
	sc := l.scenario()
	run, f, err := sc.drive()
	done := err == nil && run.State == cryptoact.StateDone
	check("RA01", "approle rotation: documented policy only; run done, verify ok", d, done, fmt.Sprintf("%d step calls", f.calls), fmt.Sprintf("run %v err %v errs %v", run.State, err, f.errs))
	if !done {
		return
	}
	newID := l.curID()
	ok := newID != l.oldID && v.loginOK(newID) && v.loginOK(l.oldID) && len(v.accessors()) == 2 && len(l.rig.statuses(apRef)) == 2
	check("RA02", "approle rotation: new secret id logs in; the old one still does during grace; both accessors exist; previous version kept", d, ok, "new and old both log in, 2 accessors", fmt.Sprintf("new!=old %v accessors %d statuses %v", newID != l.oldID, len(v.accessors()), l.rig.statuses(apRef)))

	// The token of the role can do nothing wider than the policy.
	tok := v.tokenFor(newID)
	st, _, _ := v.api("GET", "/v1/auth/approle/role/"+apRole, tok, nil)
	st2, _, _ := v.api("GET", "/v1/auth/approle/role/"+apRole+"/role-id", tok, nil)
	check("RA03", "approle rotation: the rotating identity cannot read or edit its own role (policy is not wider than the documented four paths)", d, st == 403 && st2 == 403, "role read and role-id read answer 403", fmt.Sprintf("role %d role-id %d", st, st2))

	// Grace: Finalize before it is a no-op, after it destroys the old accessor.
	fin1, e1 := l.rot.Finalize(context.Background(), tenant, apRef)
	stillOld := v.loginOK(l.oldID)
	l.rig.clk.add(2 * time.Hour)
	fin2, e2 := l.rot.Finalize(context.Background(), tenant, apRef)
	ok = !fin1 && e1 == nil && stillOld && fin2 && e2 == nil && !v.loginOK(l.oldID) && v.loginOK(newID) && len(v.accessors()) == 1 && len(l.rig.statuses(apRef)) == 1
	check("RA04", "approle rotation: Finalize inside grace changes nothing; after grace it destroys the old accessor (old secret id refused, new logs in) and drops the previous version", d, ok, "grace respected, old accessor destroyed",
		fmt.Sprintf("fin1 %v/%v stillOld %v fin2 %v/%v old-login %v accessors %d", fin1, e1, stillOld, fin2, e2, v.loginOK(l.oldID), len(v.accessors())))

	// Idempotence: a second Finalize does nothing. What the real server says to
	// a second destroy is recorded: it is not 404.
	fin3, e3 := l.rot.Finalize(context.Background(), tenant, apRef)
	dst, _, _ := v.api("POST", "/v1/auth/approle/role/"+apRole+"/secret-id-accessor/destroy", roleToken, map[string]string{"secret_id_accessor": l.oldAcc})
	check("RA05", "approle rotation: a second Finalize is a no-op", d, !fin3 && e3 == nil, fmt.Sprintf("no-op; the server answers HTTP %d to destroying an already-destroyed accessor", dst), fmt.Sprintf("fin3 %v/%v", fin3, e3))

	// The old secret id is already gone when grace ends (TTL, an operator, or a
	// hub that stopped between the destroy and the purge).
	for _, withAcc := range []bool{true, false} {
		id, what := "RA11", "accessor stored in the payload"
		if !withAcc {
			id, what = "RA12", "no accessor stored (found by secret-id/lookup)"
		}
		lg := newAPLab(t, v, withAcc)
		rg, _, eg := lg.scenario().drive()
		_, _, _ = v.api("POST", "/v1/auth/approle/role/"+apRole+"/secret-id-accessor/destroy", roleToken, map[string]string{"secret_id_accessor": lg.oldAcc})
		lg.rig.clk.add(2 * time.Hour)
		fin, fe := lg.rot.Finalize(context.Background(), tenant, apRef)
		ok := eg == nil && rg.State == cryptoact.StateDone && fin && fe == nil && len(lg.rig.statuses(apRef)) == 1 && v.loginOK(lg.curID())
		check(id, "approle rotation: the old secret id was destroyed before grace ended, "+what+": Finalize still drops the previous version, so the next rotation is not blocked", d, ok, "previous version dropped, new secret id logs in", fmt.Sprintf("run %v %v finalize %v/%v statuses %v", rg.State, eg, fin, fe, lg.rig.statuses(apRef)))
	}

	// Undo inside grace.
	l2 := newAPLab(t, v, true)
	sc2 := l2.scenario()
	if r2, _, e := sc2.drive(); e != nil || r2.State != cryptoact.StateDone {
		check("RA06", "approle rotation undo", d, false, "", fmt.Sprintf("setup run %v %v", r2.State, e))
	} else {
		n2 := l2.curID()
		uerr := l2.rot.UndoSwitch(context.Background(), sc2.plan, tenant)
		ok := uerr == nil && l2.curID() == l2.oldID && v.loginOK(l2.oldID) && !v.loginOK(n2) && len(v.accessors()) == 1 && len(l2.rig.statuses(apRef)) == 1
		check("RA06", "approle rotation undo inside grace: the old secret id is current again and logs in; the new secret id's accessor is destroyed (found by its kk_rotation metadata); nothing else touched", d, ok, "old kept, new destroyed", fmt.Sprintf("undo err %v cur==old %v new-login %v accessors %d", uerr, l2.curID() == l2.oldID, v.loginOK(n2), len(v.accessors())))
	}

	// Kill after each step, resume.
	allOK, detail := true, []string{}
	for k := 1; k <= 3; k++ {
		lk := newAPLab(t, v, true)
		sck := lk.scenario()
		runk, _, errk := sck.killAt(k)
		if errk != nil || runk.State != cryptoact.StateDone {
			allOK = false
			detail = append(detail, fmt.Sprintf("k=%d run %v err %v", k, runk.State, errk))
			continue
		}
		if len(lk.problems) > 0 || len(v.accessors()) != 2 || !v.loginOK(lk.curID()) || !v.loginOK(lk.oldID) {
			allOK = false
			detail = append(detail, fmt.Sprintf("k=%d problems %v accessors %d", k, lk.problems, len(v.accessors())))
		}
	}
	check("RA07", "approle rotation: hub killed after each of the 3 steps; the current secret id logs in at each kill; resume ends done with exactly two accessors (no orphan)", d, allOK, "3 of 3 kill points", strings.Join(detail, "; "))

	// A credential stored without an accessor id: Finalize finds it by secret-id/lookup.
	l3 := newAPLab(t, v, false)
	run3, _, err3 := l3.scenario().drive()
	l3.rig.clk.add(2 * time.Hour)
	fin, fe := l3.rot.Finalize(context.Background(), tenant, apRef)
	ok = err3 == nil && run3.State == cryptoact.StateDone && fin && fe == nil && !v.loginOK(l3.oldID) && v.loginOK(l3.curID())
	check("RA08", "approle rotation: payload without secret_id_accessor: Finalize finds the old accessor by secret-id/lookup and destroys it", d, ok, "destroyed by lookup", fmt.Sprintf("run %v %v fin %v/%v old-login %v", run3.State, err3, fin, fe, v.loginOK(l3.oldID)))

	// The new secret id is destroyed behind the hub's back: verify fails, rolled back.
	l4 := newAPLab(t, v, true)
	sc4 := l4.scenario()
	sc4.hook = func(f *faultAction) {
		f.afterCall = func(n int, call string, err error) {
			if call == "create_new_secret_id" {
				for _, acc := range v.accessors() {
					if acc != l4.oldAcc {
						_, _, _ = v.api("POST", "/v1/auth/approle/role/"+apRole+"/secret-id-accessor/destroy", roleToken, map[string]string{"secret_id_accessor": acc})
					}
				}
			}
		}
	}
	run4, _, err4 := sc4.drive()
	ok = err4 == nil && run4.State == cryptoact.StateRolledBack && v.loginOK(l4.oldID) && l4.curID() == l4.oldID && len(l4.rig.statuses(apRef)) == 1 && len(v.accessors()) == 1
	check("RA09", "approle rotation: the new secret id does not log in (destroyed behind the hub) -> rolled_back, old secret id current and valid, no pending version, no orphan accessor", d, ok, "rolled_back, old intact", fmt.Sprintf("state %v err %v accessors %d", run4.State, err4, len(v.accessors())))

	// Leak scan.
	l5 := newAPLab(t, v, true)
	_, _, _ = l5.scenario().drive()
	dump := dumpDB(l5.rig.db)
	check("RA10", "approle rotation: no secret id in any table or run record", d, !strings.Contains(dump, l5.oldID) && !strings.Contains(dump, l5.curID()), "database dump clean", "a secret id is readable in the database")
}
