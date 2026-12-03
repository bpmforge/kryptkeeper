// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/agentclient"
	cryptohost "kryptkeeper/internal/cryptoinventory/host"
)

func TestAgentHostReportUsesTenantKeystoreMACPolicy(t *testing.T) {
	p := agentHostPush{HostScanned: true, Files: []agentPushFile{{Path: "/s.p12", Kind: "p12", Mode: "600", Owner: "root", Group: "root",
		Keystore: &agentclient.KeystoreProtection{Format: "pkcs12", BagAlgorithms: []string{"pbes2-aes-256-cbc"}, MACAlgorithm: "sha256", MACIterations: 5000}}}}
	if rep := buildAgentHostReport(p, time.Now()); strings.Contains(strings.Join(rep.Findings, "\n"), "KEYSTORE") {
		t.Fatalf("default policy raised: %v", rep.Findings)
	}
	rep := buildAgentHostReportFor(p, time.Now(), 10000)
	if !strings.Contains(strings.Join(rep.Findings, "\n"), "KEYSTORE") {
		t.Fatalf("stricter tenant policy did not raise: %v", rep.Findings)
	}
}

func TestKeystoreMinMACComesFromTheAgentsTenant(t *testing.T) {
	e := newCryptoEnv(t)
	ctx := context.Background()
	pol, _ := e.svc.Store.Policy(ctx, "acme")
	pol.KeystoreMinMACIterations = 12345
	if err := e.svc.Store.SetPolicy(ctx, "acme", pol, "test", time.Now()); err != nil {
		t.Fatal(err)
	}
	store := NewAgentStore()
	ingest := &bluetoothIngest{ingester: cryptohost.Ingester{Store: e.svc.Store}}
	// An agent with no enrollment token is in the default tenant: default policy.
	if got := ingest.keystoreMinMAC(ctx, store, "unknown-agent"); got != 2048 {
		t.Errorf("default tenant: %d", got)
	}
	var nilIngest *bluetoothIngest
	if got := nilIngest.keystoreMinMAC(ctx, store, "a"); got != 2048 {
		t.Errorf("nil ingest: %d", got)
	}
}
