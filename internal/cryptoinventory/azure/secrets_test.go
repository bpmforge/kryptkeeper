// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	inv "kryptkeeper/internal/cryptoinventory"
)

// The bodies follow the Key Vault 7.4 Get Secrets and the AKS 2025-05-01
// managedClusters list references; they are not recordings of a live tenant.

const valueMarker = "SENTINEL-secret-value-do-not-leak"

type secretsFx struct {
	arm, vault *fake
	c          *Collector
	src        inv.Source
	creds      inv.Credentials
}

func newSecretsFx(t *testing.T) *secretsFx {
	arm, vault := newFake(t, armToken), newFake(t, vaultToken)
	// A hostile or careless response may carry a value in any field the
	// collector does not decode: none of these may surface.
	vault.set("/secrets?api-version=7.4", 200, `{"value":[
{"id":"{{SELF}}/secrets/db-password","contentType":"text/plain","value":"`+valueMarker+`","attributes":{"enabled":true,"created":1700000000,"updated":1700000100,"exp":1900000000,"nbf":1699990000,"recoveryLevel":"Recoverable+Purgeable"},"tags":{"k":"`+valueMarker+`"}},
{"id":"{{SELF}}/secrets/off","attributes":{"enabled":false,"created":1600000000,"updated":1600000000}}],
"nextLink":"{{SELF}}/secrets?api-version=7.4&$skiptoken=p2"}`)
	vault.set("/secrets?api-version=7.4&$skiptoken=p2", 200, `{"value":[
{"id":"{{SELF}}/secrets/cert-key","managed":true,"attributes":{"enabled":true,"created":1700000000}}]}`)

	cl := func(name string, kms string) string {
		return `{"id":"/subscriptions/` + sub + `/resourcegroups/rg/providers/Microsoft.ContainerService/managedClusters/` + name + `","name":"` + name + `","location":"eastus",
"properties":{"kubernetesVersion":"1.30.1","provisioningState":"Succeeded","securityProfile":` + kms + `}}`
	}
	arm.set("/subscriptions/"+sub+"/providers/Microsoft.ContainerService/managedClusters", 200, `{"value":[`+
		cl("plain", `{}`)+`,`+cl("kms", `{"azureKeyVaultKms":{"enabled":true,"keyId":"{{VAULT_KEY}}/keys/k1/0123","keyVaultNetworkAccess":"Private"}}`)+`],
"nextLink":"{{SELF}}/subscriptions/`+sub+`/providers/Microsoft.ContainerService/managedClusters?api-version=2025-05-01&$skiptoken=n2"}`)
	arm.set("/subscriptions/"+sub+"/providers/Microsoft.ContainerService/managedClusters?api-version=2025-05-01&$skiptoken=n2", 200,
		`{"value":[`+cl("half", `{"azureKeyVaultKms":{"enabled":true}}`)+`]}`)
	arm.subs = strings.NewReplacer("{{VAULT_KEY}}", vault.URL)
	return &secretsFx{
		arm: arm, vault: vault,
		c:     NewWithOptions(Options{ARMBase: arm.URL, HTTPClient: arm.Client(), AnyVaultHost: true}),
		src:   inv.Source{ID: "s", Provider: inv.ProviderAzure, Scope: inv.SourceScope{SubscriptionID: sub, VaultURLs: []string{vault.URL}, Services: []string{ServiceKeyVaultSecrets, ServiceAKS}}},
		creds: inv.Credentials{Token: vaultToken, ManagementToken: armToken},
	}
}

func TestKeyVaultSecretsMetadata(t *testing.T) {
	fx := newSecretsFx(t)
	res, err := fx.c.Collect(context.Background(), fx.src, fx.creds)
	if err != nil || res.Partial() {
		t.Fatalf("%v %+v", err, res.ServiceErrors)
	}
	secrets := map[string]inv.Asset{}
	for _, a := range res.Assets {
		if a.Kind == inv.KindSecret {
			secrets[a.Name] = a
		}
	}
	if len(secrets) != 3 {
		t.Fatalf("%d secrets over two pages", len(secrets))
	}
	db := secrets["db-password"]
	for k, want := range map[string]any{
		"created_at": "2023-11-14T22:13:20Z", "last_changed_at": "2023-11-14T22:15:00Z", "expires_at": "2030-03-17T17:46:40Z",
		"recovery_level": "Recoverable+Purgeable", "content_type_present": true, "managed": false,
	} {
		if db.Attributes[k] != want {
			t.Errorf("%s = %v, want %v", k, db.Attributes[k], want)
		}
	}
	if db.Subtype != SubtypeSecret || db.State != "Enabled" || secrets["off"].State != "Disabled" || secrets["cert-key"].Attributes["managed"] != true {
		t.Errorf("%+v", secrets)
	}
	if _, ok := secrets["off"].Attributes["expires_at"]; ok {
		t.Error("an unset expiry was invented")
	}
	if !strings.HasSuffix(db.NativeID, "/secrets/db-password") {
		t.Errorf("native id %q", db.NativeID)
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), valueMarker) {
		t.Error("a secret value or tag reached the result")
	}
}

// The request set is the whole attack surface: a list per vault and nothing
// that names a secret.
func TestKeyVaultSecretsNeverRequestAValue(t *testing.T) {
	fx := newSecretsFx(t)
	if _, err := fx.c.Collect(context.Background(), fx.src, fx.creds); err != nil {
		t.Fatal(err)
	}
	reqs := fx.vault.requests()
	if len(reqs) != 2 {
		t.Fatalf("%d vault requests", len(reqs))
	}
	for _, r := range reqs {
		if r.method != http.MethodGet || r.path != "/secrets" {
			t.Errorf("unexpected request %s %s", r.method, r.path)
		}
	}
	for _, r := range fx.arm.requests() {
		if strings.Contains(r.path, "/secrets") {
			t.Errorf("ARM asked about secrets: %s", r.path)
		}
	}
}

func TestKeyVaultSecretsRefusalIsPartial(t *testing.T) {
	fx := newSecretsFx(t)
	fx.vault.set("/secrets?api-version=7.4", 403, `{"error":{"code":"Forbidden","message":"`+valueMarker+`"}}`)
	res, err := fx.c.Collect(context.Background(), fx.src, fx.creds)
	if err != nil {
		t.Fatal(err)
	}
	got := serviceErrors(res)
	if got[ServiceKeyVaultSecrets] != inv.ClassAccessDenied || !res.Partial() {
		t.Fatalf("%+v", res.ServiceErrors)
	}
	for _, e := range res.ServiceErrors {
		if strings.Contains(e.Detail, valueMarker) {
			t.Error("a response body reached an error")
		}
	}
}

func TestSecretsAndAKSAreOptIn(t *testing.T) {
	fx := newSecretsFx(t)
	fx.src.Scope.Services = nil
	if _, err := fx.c.Collect(context.Background(), fx.src, fx.creds); err != nil {
		t.Fatal(err)
	}
	for _, r := range fx.vault.requests() {
		if r.path == "/secrets" {
			t.Errorf("secrets listed without being named: %s", r.path)
		}
	}
	for _, r := range fx.arm.requests() {
		if strings.Contains(r.path, "ContainerService") {
			t.Errorf("AKS read without being named: %s", r.path)
		}
	}
}

func TestSecretsPageLinkKeepsTheHost(t *testing.T) {
	tg := target{"https", "myvault.vault.azure.net", "t"}
	got, err := nextSecretsPage("https://MyVault.vault.azure.net:443/secrets?api-version=7.2&$skiptoken=x", tg)
	if err != nil || got != "https://myvault.vault.azure.net/secrets?api-version=7.2&$skiptoken=x" {
		t.Errorf("%q %v", got, err)
	}
	for _, bad := range []string{"https://evil.example/secrets", "http://myvault.vault.azure.net/secrets", "https://myvault.vault.azure.net:8443/secrets", "https://u:p@myvault.vault.azure.net/secrets"} {
		if _, err := nextSecretsPage(bad, tg); err == nil {
			t.Errorf("%s followed", bad)
		}
	}
}

func TestAKSSecretsEncryption(t *testing.T) {
	fx := newSecretsFx(t)
	res, err := fx.c.Collect(context.Background(), fx.src, fx.creds)
	if err != nil || res.Partial() {
		t.Fatalf("%v %+v", err, res.ServiceErrors)
	}
	by := map[string]inv.Asset{}
	for _, a := range res.Assets {
		if a.Subtype == SubtypeK8sCluster {
			by[a.Name] = a
		}
	}
	if len(by) != 3 {
		t.Fatalf("%d clusters", len(by))
	}
	if p := by["plain"]; p.Encryption != inv.EncryptionNone || p.Attributes["secrets_encryption"] != "off" || p.Attributes["managed"] != true || p.Attributes["provider"] != "azure-aks" {
		t.Errorf("%+v", p)
	}
	k := by["kms"]
	if k.Encryption != inv.EncryptionKMS || k.Attributes["secrets_encryption"] != "kms" || k.Attributes["key_vault_network_access"] != "Private" ||
		!strings.HasSuffix(k.Attributes["kms_key"].(string), "/keys/k1") {
		t.Errorf("%+v", k)
	}
	if h := by["half"]; h.Encryption != inv.EncryptionKMS || h.Attributes["unreadable"] == nil {
		t.Errorf("enabled with no key id: %+v", h)
	}
	var linked bool
	for _, l := range res.Links {
		if l.Relation == inv.RelProtects && l.From.Kind == inv.KindKey && l.To.NativeID == k.NativeID && strings.HasSuffix(l.From.NativeID, "/keys/k1") {
			linked = true
		}
	}
	if !linked {
		t.Errorf("no key link: %+v", res.Links)
	}
}
