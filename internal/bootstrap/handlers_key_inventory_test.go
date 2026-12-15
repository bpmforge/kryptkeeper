// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

	"kryptkeeper/internal/keyinventory"
	"kryptkeeper/internal/sshkeys"
)

// W17-03: the W15-01 cloud key inventory, wired. Sources are injected
// through the newKeyInventorySources package var (the cloud_discovery
// precedent) so these run with no cloud credentials.

type fakeKeySource struct {
	provider string
	keys     []keyinventory.Key
	err      error
}

func (f fakeKeySource) Provider() string { return f.provider }
func (f fakeKeySource) ListKeys(context.Context) ([]keyinventory.Key, error) {
	return f.keys, f.err
}

func withKeySources(t *testing.T, sources ...keyinventory.KeySource) {
	t.Helper()
	prev := newKeyInventorySources
	newKeyInventorySources = func(context.Context) []keyinventory.KeySource { return sources }
	t.Cleanup(func() { newKeyInventorySources = prev })
}

func TestKeyInventoryAggregatesAcrossProviders(t *testing.T) {
	withKeySources(t,
		fakeKeySource{provider: "aws-kms", keys: []keyinventory.Key{
			{Provider: "aws-kms", KeyID: "arn:aws:kms:k1", Algorithm: "RSA_2048", PQCReadiness: "vulnerable"},
		}},
		fakeKeySource{provider: "gcp-kms", keys: []keyinventory.Key{
			{Provider: "gcp-kms", KeyID: "projects/p/k2", Algorithm: "ML-DSA-65", PQCReadiness: "quantum_safe"},
		}},
	)
	withSSHUserInventory(t, sshkeys.NewInventory())
	inv := collectKeyInventory(context.Background())
	if len(inv.Keys) != 2 {
		t.Fatalf("expected 2 keys across providers: %+v", inv.Keys)
	}
	s := summarizeKeyPQC(inv)
	if s.Total != 2 {
		t.Fatalf("summary: %+v", s)
	}
}

// A dead provider must degrade, never sink the others.
func TestKeyInventoryProviderFailureIsPartialNotFatal(t *testing.T) {
	withKeySources(t,
		fakeKeySource{provider: "aws-kms", keys: []keyinventory.Key{{Provider: "aws-kms", KeyID: "k1", PQCReadiness: "vulnerable"}}},
		fakeKeySource{provider: "azure-kv", err: errors.New("vault unreachable")},
	)
	withSSHUserInventory(t, sshkeys.NewInventory())
	inv := collectKeyInventory(context.Background())
	if len(inv.Keys) != 1 {
		t.Fatalf("the healthy provider's keys must still be returned: %+v", inv.Keys)
	}
	if len(inv.Errors) != 1 {
		t.Fatalf("the failure must be reported, not swallowed: %+v", inv.Errors)
	}
}

// CLOUD-001: raw SDK errors carry ARNs and account ids; a reader of the
// collection gets the provider name only.
func TestKeyInventoryErrorsAreGeneric(t *testing.T) {
	const raw = "operation error KMS: ListKeys, AccessDeniedException: User: arn:aws:sts::123456789012:assumed-role/hub/i-0abc is not authorized"
	withKeySources(t, fakeKeySource{provider: "aws-kms", err: errors.New(raw)})
	withSSHUserInventory(t, sshkeys.NewInventory())
	got := strings.Join(sanitizeInventoryErrors(collectKeyInventory(context.Background()).Errors), "|")
	if strings.Contains(got, "arn:aws") || strings.Contains(got, "123456789012") {
		t.Fatalf("cloud identifiers leaked: %s", got)
	}
	if !strings.Contains(got, "cloud key inventory unavailable: aws-kms") {
		t.Fatalf("expected generic provider error, got %s", got)
	}
}

// W24-33: SSH host/user keys join the cloud keys; a hung provider is bounded.

type sshEndpointsDiscovery struct {
	DiscoveryProvider
	eps []DiscoveryEndpoint
}

func (d sshEndpointsDiscovery) ListEndpoints(_ context.Context, q DiscoveryEndpointQuery) (DiscoveryEndpointResult, error) {
	return DiscoveryEndpointResult{Endpoints: d.eps}, nil
}

func withSSHUserInventory(t *testing.T, inv *sshkeys.Inventory) {
	t.Helper()
	prev := sshUserKeyInventory
	sshUserKeyInventory = inv
	t.Cleanup(func() { sshUserKeyInventory = prev })
}

func TestKeyInventoryIncludesSSHHostAndUserKeys(t *testing.T) {
	withKeySources(t, fakeKeySource{provider: "aws-kms", keys: []keyinventory.Key{{Provider: "aws-kms", KeyID: "k1", PQCReadiness: "vulnerable"}}})
	inv := sshkeys.NewInventory()
	inv.Add(sshkeys.SSHKey{Fingerprint: "SHA256:u1", KeyType: sshkeys.RSA, BitSize: 2048, Host: "h2", IsAuthorized: true})
	withSSHUserInventory(t, inv)
	disc := sshEndpointsDiscovery{eps: []DiscoveryEndpoint{
		{Hostname: "h1", Port: 22, Protocol: "ssh", SSHHostKeyAlgorithms: []string{"ssh-ed25519", "ssh-rsa"}},
		{Hostname: "h3", Port: 22, Protocol: "ssh"},
	}}
	registerKeyInventoryHandler(http.NewServeMux(), disc)
	t.Cleanup(func() { keyInventoryDiscovery = nil })
	got := collectKeyInventory(context.Background())
	if len(got.Keys) != 4 {
		t.Fatalf("unexpected: %+v", got.Keys)
	}
	var user *keyinventory.Key
	hosts := 0
	for i, k := range got.Keys {
		switch k.Provider {
		case "ssh-user":
			user = &got.Keys[i]
		case "ssh-host":
			hosts++
			if k.KeyType != "host" {
				t.Errorf("host key_type %q", k.KeyType)
			}
		}
	}
	if hosts != 2 || user == nil || user.KeyType != "user" || user.Algorithm != "RSA_2048" || !user.Stale {
		t.Fatalf("rows wrong: hosts=%d user=%+v", hosts, user)
	}
}

func TestKeyInventoryPartialOutageWithin5s(t *testing.T) {
	release := make(chan struct{})
	t.Cleanup(func() { close(release) })
	withKeySources(t,
		hungKeySource{provider: "slow-kms", release: release},
		fakeKeySource{provider: "aws-kms", keys: []keyinventory.Key{{Provider: "aws-kms", KeyID: "k1", PQCReadiness: "vulnerable"}}},
	)
	withSSHUserInventory(t, sshkeys.NewInventory())
	start := time.Now()
	got := collectKeyInventory(context.Background())
	elapsed := time.Since(start)
	if elapsed > 5*time.Second || elapsed < 2500*time.Millisecond {
		t.Fatalf("elapsed=%s", elapsed)
	}
	errs := sanitizeInventoryErrors(got.Errors)
	if len(errs) != 1 || errs[0] != "cloud key inventory unavailable: slow-kms" || len(got.Keys) != 1 {
		t.Fatalf("unexpected: %+v %+v", got.Keys, errs)
	}
}

type hungKeySource struct {
	provider string
	release  chan struct{}
}

func (h hungKeySource) Provider() string { return h.provider }
func (h hungKeySource) ListKeys(context.Context) ([]keyinventory.Key, error) {
	<-h.release
	return nil, nil
}
