// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"kryptkeeper/internal/connectors"
	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
)

// The Vault and OpenBao calls of an AppRole rotation, through the shared
// connectors.VaultAPI so one place decides how Vault is called:
//
//	POST auth/<mount>/login                                  login (role_id, secret_id)
//	POST auth/<mount>/role/<role>/secret-id                  create a secret id
//	GET  auth/<mount>/role/<role>/secret-id?list=true        list accessors
//	POST auth/<mount>/role/<role>/secret-id-accessor/lookup  read an accessor's metadata
//	POST auth/<mount>/role/<role>/secret-id-accessor/destroy destroy an accessor
//	POST auth/<mount>/role/<role>/secret-id/lookup           find the accessor of a secret id
//
// The role's own token needs `update` on the create and the lookup paths and
// `list` and `update` on the accessor paths; docs/ops/ACTIONS.md carries the
// policy. Nothing else is called.

const (
	fieldAccessor = "secret_id_accessor"
	// metaKey tags the secret ids this rotation creates, so a cleanup destroys
	// only its own leftovers.
	metaKey = "kk_rotation"
)

var vaultSegment = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

// approleConf is the connection part of an AppRole payload.
type approleConf struct {
	base, namespace, mount, role, roleID, secretID string
}

func parseAppRole(p Payload) (approleConf, error) {
	c := approleConf{
		base: strings.TrimRight(p.str("base_url"), "/"), namespace: p.str("namespace"),
		mount: strings.Trim(p.str("mount"), "/"), role: p.str("role_name"),
		roleID: p.str("role_id"), secretID: p.str("secret_id"),
	}
	if c.mount == "" {
		c.mount = "approle"
	}
	u, err := url.Parse(c.base)
	if err != nil || u.Host == "" || (u.Scheme != "https" && u.Scheme != "http") || c.roleID == "" || c.secretID == "" {
		return approleConf{}, ErrNotRotatable
	}
	if !vaultSegment.MatchString(c.role) {
		return approleConf{}, ErrNotRotatable
	}
	for _, seg := range strings.Split(c.mount, "/") {
		if !vaultSegment.MatchString(seg) {
			return approleConf{}, ErrNotRotatable
		}
	}
	return c, nil
}

func (c approleConf) rolePath() string { return "/v1/auth/" + c.mount + "/role/" + c.role }

func (j *job) vault(c approleConf) (*connectors.VaultAPI, error) {
	if j.r.HTTP == nil {
		return nil, ErrNotConfigured
	}
	return &connectors.VaultAPI{
		Label: "approle_rotation", BaseURL: c.base, Namespace: c.namespace,
		RoleID: c.roleID, SecretID: c.secretID, AppRoleMount: c.mount, Client: j.r.HTTP(c.base),
	}, nil
}

// vaultErr reduces a Vault error to a class with no body, address or secret.
func vaultErr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	var se *connectors.VaultStatusError
	if errors.As(err, &se) {
		return fmt.Errorf("%w: HTTP %d", ErrVaultCall, se.Status)
	}
	return ErrVaultCall
}

// session logs in with the payload's own role id and secret id.
func (j *job) session(ctx context.Context, p Payload) (*connectors.VaultAPI, string, approleConf, error) {
	c, err := parseAppRole(p)
	if err != nil {
		return nil, "", c, err
	}
	api, err := j.vault(c)
	if err != nil {
		return nil, "", c, err
	}
	tok, err := api.ClientToken(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, "", c, ctx.Err()
		}
		return nil, "", c, ErrLoginFailed // the login error text names the connector, not the secret, but stays out of ours
	}
	return api, tok, c, nil
}

func (j *job) describeAppRole(ctx context.Context) (before, after map[string]string, steps, undo []cryptoact.PlannedStep, err error) {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return
	}
	p, err := j.r.open(st.cur)
	if err != nil {
		return
	}
	_, _, c, err := j.session(ctx, p)
	if err != nil {
		return
	}
	common := map[string]string{"tenant": j.tenant, "kind": string(KindAppRole), "account": c.role, "host": c.base}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range common {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	before = with(map[string]string{"version": strconv.Itoa(st.cur.Number), "login": "works"})
	after = with(map[string]string{"new_id": "made by Vault", "old_id": "destroyed after the grace period, once the new one is verified"})
	steps = []cryptoact.PlannedStep{
		{Call: callStageAppRole, Params: with(nil), Precondition: map[string]string{"previous_slot": "free"}, Expect: map[string]string{"pending_version": "staged"}},
		{Call: callVerifyNewSecret, Params: with(nil), Expect: map[string]string{"login_with_new_id": "ok"}},
		{Call: callSwitch, Params: with(nil), Expect: map[string]string{"current_version": "the new id"}},
	}
	undo = []cryptoact.PlannedStep{
		{Call: callSwitchBack, Params: with(nil), Expect: map[string]string{"current_version": "the old id"}},
		{Call: callRevokeNewSecretID, Params: with(nil), Expect: map[string]string{"leftover_ids": "none from this rotation"}},
	}
	return before, after, steps, undo, nil
}

type secretIDResp struct {
	Data struct {
		SecretID string `json:"secret_id"`
		Accessor string `json:"secret_id_accessor"`
	} `json:"data"`
}

// stageAppRole creates the new secret id over the role's own session and
// stages it as the pending version. A pending version already there means the
// step ran before and was not recorded.
func (j *job) stageAppRole(ctx context.Context) error {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return err
	}
	if st.inFlight() {
		return nil
	}
	if !st.idle() {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, credversions.ErrPreviousBusy)
	}
	p, err := j.r.open(st.cur)
	if err != nil {
		return err
	}
	api, tok, c, err := j.session(ctx, p)
	if err != nil {
		return err
	}
	meta, _ := json.Marshal(map[string]string{metaKey: markerFor(j.tenant, j.ref)})
	raw, err := api.Do(ctx, http.MethodPost, c.rolePath()+"/secret-id", tok, map[string]string{"metadata": string(meta)})
	if err != nil {
		return vaultErr(ctx, err)
	}
	var out secretIDResp
	if err := json.Unmarshal(raw, &out); err != nil || out.Data.SecretID == "" || out.Data.Accessor == "" {
		return ErrVaultCall
	}
	np := p.clone()
	np.set("secret_id", out.Data.SecretID)
	np.set(fieldAccessor, out.Data.Accessor)
	env, err := j.r.seal(np)
	if err == nil {
		_, err = j.r.Versions.BeginRotation(ctx, j.tenant, j.ref, env)
	}
	if err != nil {
		// The new secret id is not stored; do not leave it alive.
		_ = j.destroyAccessor(context.WithoutCancel(ctx), api, tok, c, out.Data.Accessor) // best-effort cleanup; the store error is what the caller needs
		return mapBusy(err)
	}
	return nil
}

func (j *job) destroyAccessor(ctx context.Context, api *connectors.VaultAPI, tok string, c approleConf, accessor string) error {
	if accessor == "" {
		return nil
	}
	_, err := api.Do(ctx, http.MethodPost, c.rolePath()+"/secret-id-accessor/destroy", tok, map[string]string{"secret_id_accessor": accessor})
	var se *connectors.VaultStatusError
	if errors.As(err, &se) && (se.Status == http.StatusNotFound || se.Status == http.StatusBadRequest) {
		return nil // already gone
	}
	// OpenBao and Vault answer 500 for an accessor that is gone. Ask the list
	// rather than read the error text.
	if err != nil && se != nil && accessorGone(ctx, api, tok, c, accessor) {
		return nil
	}
	if err != nil {
		return vaultErr(ctx, err)
	}
	return nil
}

// accessorGone reports whether the role's own list no longer names accessor.
// Anything that does not prove it is reported as not gone.
func accessorGone(ctx context.Context, api *connectors.VaultAPI, tok string, c approleConf, accessor string) bool {
	keys, err := listAccessors(ctx, api, tok, c)
	return err == nil && !slices.Contains(keys, accessor)
}

// listAccessors names the role's live secret id accessors.
func listAccessors(ctx context.Context, api *connectors.VaultAPI, tok string, c approleConf) ([]string, error) {
	raw, err := api.Do(ctx, http.MethodGet, c.rolePath()+"/secret-id?list=true", tok, nil)
	if err != nil {
		var se *connectors.VaultStatusError
		if errors.As(err, &se) && se.Status == http.StatusNotFound {
			return nil, nil // no secret ids at all
		}
		return nil, vaultErr(ctx, err)
	}
	var list struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, ErrVaultCall
	}
	return list.Data.Keys, nil
}

// verifyNewSecret is the login with the pending secret id, before the switch.
func (j *job) verifyNewSecret(ctx context.Context) error {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return err
	}
	if st.switched() {
		return nil
	}
	if !st.hasPend {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, credversions.ErrNoPending)
	}
	np, err := j.r.open(*st.pending)
	if err != nil {
		return err
	}
	_, _, _, err = j.session(ctx, np)
	return err
}

// verifyAppRole is the login with the stored current secret id.
func (j *job) verifyAppRole(ctx context.Context) (cryptoact.VerifyResult, error) {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	p, err := j.r.open(st.cur)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	if _, _, _, err := j.session(ctx, p); err != nil {
		if ctx.Err() != nil {
			return cryptoact.VerifyResult{}, ctx.Err()
		}
		return cryptoact.VerifyResult{Mismatches: []string{"login"}}, nil
	}
	return cryptoact.VerifyResult{OK: true}, nil
}

// revokeNewSecretIDs is the last undo step: after the switch back, destroy the
// secret ids this rotation created that no stored version names. They are
// found by the metadata the creation set, so it needs no identifier from the
// version that was just dropped, and it also clears one left by a crash
// between the creation and the staging.
func (j *job) revokeNewSecretIDs(ctx context.Context) error {
	st, err := j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return err
	}
	if !st.idle() {
		return nil // the switch back has not happened yet
	}
	p, err := j.r.open(st.cur)
	if err != nil {
		return err
	}
	api, tok, c, err := j.session(ctx, p)
	if err != nil {
		return err
	}
	keys, err := listAccessors(ctx, api, tok, c)
	if err != nil {
		return err
	}
	keep := p.str(fieldAccessor)
	marker := markerFor(j.tenant, j.ref)
	for _, acc := range keys {
		if acc == keep {
			continue
		}
		body, err := api.Do(ctx, http.MethodPost, c.rolePath()+"/secret-id-accessor/lookup", tok, map[string]string{"secret_id_accessor": acc})
		if err != nil {
			return vaultErr(ctx, err)
		}
		var look struct {
			Data struct {
				Metadata map[string]string `json:"metadata"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &look) != nil || look.Data.Metadata[metaKey] != marker {
			continue
		}
		if err := j.destroyAccessor(ctx, api, tok, c, acc); err != nil {
			return err
		}
	}
	return nil
}

// Finalize retires the previous version of a rotated credential once the new
// one is verified and the grace period has passed. For an AppRole it destroys
// the old secret id's accessor first; then it drops the version. It reports
// whether it retired anything. Until then an undo can still switch back.
func (r *Rotator) Finalize(ctx context.Context, tenant, ref string) (bool, error) {
	if err := r.ready(); err != nil {
		return false, err
	}
	st, err := r.state(ctx, tenant, ref)
	if err != nil {
		return false, err
	}
	if !st.hasPre || st.cur.VerifiedAt.IsZero() || st.prev.GraceExpiresAt.IsZero() || r.now().Before(st.prev.GraceExpiresAt) {
		return false, nil
	}
	p, err := r.open(st.cur)
	if err != nil {
		return false, err
	}
	if k, _ := KindOf(p); k == KindAppRole {
		j := &job{r: r, tenant: tenant, ref: ref, kind: KindAppRole}
		op, err := r.open(*st.prev)
		if err != nil {
			return false, err
		}
		api, tok, c, err := j.session(ctx, p)
		if err != nil {
			return false, err
		}
		acc := op.str(fieldAccessor)
		if acc == "" {
			acc, err = j.accessorOf(ctx, api, tok, c, op.str("secret_id"))
			if err != nil {
				return false, err
			}
		}
		if err := j.destroyAccessor(ctx, api, tok, c, acc); err != nil {
			return false, err
		}
	}
	if err := r.Versions.Purge(ctx, tenant, ref); err != nil {
		if errors.Is(err, credversions.ErrNoPrevious) || errors.Is(err, credversions.ErrGraceActive) || errors.Is(err, credversions.ErrNotVerified) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

func (j *job) accessorOf(ctx context.Context, api *connectors.VaultAPI, tok string, c approleConf, secretID string) (string, error) {
	raw, err := api.Do(ctx, http.MethodPost, c.rolePath()+"/secret-id/lookup", tok, map[string]string{"secret_id": secretID})
	if err != nil {
		var se *connectors.VaultStatusError
		if errors.As(err, &se) && (se.Status == http.StatusNotFound || se.Status == http.StatusBadRequest) {
			return "", nil // the old secret id is already gone
		}
		return "", vaultErr(ctx, err)
	}
	if len(raw) == 0 {
		return "", nil // OpenBao and Vault answer 204 for a secret id that is gone
	}
	var out struct {
		Data struct {
			Accessor string `json:"secret_id_accessor"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return "", ErrVaultCall
	}
	return out.Data.Accessor, nil
}
