// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"kryptkeeper/internal/agentinstall"
)

func TestHostTypesCannotBeFiledThroughTheGenericProposer(t *testing.T) {
	e := newSettingsEnv(t)
	for _, ty := range hostTypes {
		rec := e.call(e.admin, http.MethodPost, "/api/v1/pending-actions", map[string]any{"action_type": ty, "params": map[string]string{"tenant": "acme"}})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST /pending-actions with %s: %d %s", ty, rec.Code, rec.Body)
		}
	}
}

func TestOutboundSealerRoundTripAndNoPassphrase(t *testing.T) {
	t.Setenv("APP_CREDENTIAL_STORE_PASSPHRASE", "")
	t.Setenv("KRYPTKEEPER_KEYSTORE_PASSPHRASE", "")
	if NewOutboundSealerFromEnv() != nil {
		t.Fatal("a sealer exists without a passphrase")
	}
	t.Setenv("APP_CREDENTIAL_STORE_PASSPHRASE", "test-passphrase-for-the-sealer")
	s := NewOutboundSealerFromEnv()
	if s == nil {
		t.Fatal("no sealer with a passphrase")
	}
	secret := []byte("KK-PLANTED-SEAL-SECRET-91ab")
	env, err := s.Seal(secret)
	if err != nil || strings.Contains(env, string(secret)) {
		t.Fatalf("seal: %v, plaintext in envelope: %v", err, strings.Contains(env, string(secret)))
	}
	got, err := s.Open(env)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open: %q %v", got, err)
	}
	t.Setenv("APP_CREDENTIAL_STORE_PASSPHRASE", "another-passphrase-entirely")
	if _, err := NewOutboundSealerFromEnv().Open(env); err == nil {
		t.Fatal("an envelope opened under another passphrase")
	}
}

type outcomeCall struct {
	tenant, target string
	ok             bool
	at             time.Time
}

func recordOutcomes(t *testing.T) (*[]outcomeCall, *sync.Mutex) {
	t.Helper()
	var mu sync.Mutex
	var calls []outcomeCall
	SetStepdownOutcomeRecorder(func(_ context.Context, tenant, target string, ok bool, at time.Time) error {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, outcomeCall{tenant, target, ok, at})
		return nil
	})
	t.Cleanup(func() { SetStepdownOutcomeRecorder(nil) })
	return &calls, &mu
}

func TestReportStepdownUseCountsOnlyTheAccountsOwnOutcomes(t *testing.T) {
	calls, mu := recordOutcomes(t)
	target := ManagedTarget{ID: "host-1", Tenant: "acme"}
	started := time.Now().Add(-time.Minute)
	cases := []struct {
		name    string
		outcome string
		refused bool
		want    int
		wantOK  bool
	}{
		{"installed", agentinstall.OutcomeInstalled, false, 1, true},
		{"verified", agentinstall.OutcomeInstalledVerified, false, 1, true},
		{"login refused", "ssh_failed", true, 1, false},
		{"write failed", agentinstall.OutcomeWriteFailed, false, 1, false},
		{"reload failed", agentinstall.OutcomeReloadFailed, false, 1, false},
		{"network or CA failure", "ssh_failed", false, 0, false},
	}
	for _, c := range cases {
		mu.Lock()
		*calls = nil
		mu.Unlock()
		reportStepdownUse(context.Background(), target, started, c.outcome, c.refused)
		mu.Lock()
		n, first := len(*calls), outcomeCall{}
		if n > 0 {
			first = (*calls)[0]
		}
		mu.Unlock()
		if n != c.want || (n > 0 && (first.ok != c.wantOK || first.target != "host-1" || !first.at.Equal(started))) {
			t.Errorf("%s: %d calls, first %+v", c.name, n, first)
		}
	}
	if !sshAuthRefused(errors.New("ssh: handshake failed: ssh: unable to authenticate, attempted methods [none]")) || sshAuthRefused(errors.New("dial tcp: i/o timeout")) || sshAuthRefused(nil) {
		t.Error("sshAuthRefused misclassifies")
	}
}

func TestSIEMCriticalActingEvents(t *testing.T) {
	for _, a := range []string{"action.run.needs_attention", "action.run.verify_failed", "access.stepdown.switched_back"} {
		for _, o := range []AuditOutcome{AuditOutcomeSuccess, AuditOutcomeFailure} {
			if ev, sev, ok := mapAuditActionToSIEM(a, o); !ok || ev != a || sev != "critical" {
				t.Errorf("%s/%s: %q %q %v", a, o, ev, sev, ok)
			}
		}
	}
	if _, sev, _ := mapAuditActionToSIEM("action.run.verified", AuditOutcomeSuccess); sev != "info" {
		t.Errorf("a verified run is %q, want info", sev)
	}
	if _, sev, _ := mapAuditActionToSIEM("action.run.step_failed", AuditOutcomeFailure); sev != "warning" {
		t.Errorf("a failed step is %q, want warning", sev)
	}
}
