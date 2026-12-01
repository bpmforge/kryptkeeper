// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package azure

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/cryptopolicy"
)

// The bodies below are written from the published Azure REST API reference
// (Key Vault 7.4, Microsoft.Storage 2023-01-01, Microsoft.Compute 2023-04-02,
// Microsoft.Sql 2021-11-01). They are not recordings: proving the collector
// against a live subscription needs an Azure account.

const (
	sub         = "11111111-2222-3333-4444-555555555555"
	vaultToken  = "SENTINEL-VAULT-TOKEN"
	armToken    = "SENTINEL-ARM-TOKEN"
	clientToken = "SENTINEL-CLIENT-SECRET"
)

type reply struct {
	status int
	body   string
}

type request struct{ method, path, query, auth string }

// fake plays one Azure host. Bodies may name {{SELF}}, {{ARM}}, {{VAULT_A}},
// {{VAULT_B}} and {{EVIL}}, which the fixture fills in once every server has an
// address.
type fake struct {
	*httptest.Server
	mu     sync.Mutex
	want   string // bearer token this host accepts
	routes map[string]reply
	log    []request
	subs   *strings.Replacer
}

func newFake(t *testing.T, want string) *fake {
	f := &fake{want: want, routes: map[string]reply{}}
	f.Server = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.Close)
	return f
}

func (f *fake) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.log = append(f.log, request{r.Method, r.URL.Path, r.URL.RawQuery, r.Header.Get("Authorization")})
	rep, ok := f.routes[r.URL.Path+"?"+r.URL.RawQuery]
	if !ok {
		rep, ok = f.routes[r.URL.Path]
	}
	subs := f.subs
	f.mu.Unlock()
	if f.want != "" && r.Header.Get("Authorization") != "Bearer "+f.want {
		http.Error(w, `{"error":{"code":"Unauthorized"}}`, http.StatusUnauthorized)
		return
	}
	if !ok {
		http.Error(w, `{"error":{"code":"NotFound"}}`, http.StatusNotFound)
		return
	}
	if rep.status == 0 {
		rep.status = 200
	}
	body := strings.ReplaceAll(rep.body, "{{SELF}}", f.URL)
	if subs != nil {
		body = subs.Replace(body)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(rep.status)
	_, _ = w.Write([]byte(body))
}

func (f *fake) set(path string, status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.routes[path] = reply{status, body}
}

func (f *fake) requests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.log)
}

type fixture struct {
	arm, login, vaultA, vaultB, evil *fake
}

func fakeN(n int) string {
	// Filler bytes standing in for a public modulus: a leading zero (as
	// Key Vault's encoding may carry) then n bytes.
	raw := make([]byte, n+1)
	raw[1] = 0x80
	return base64.RawURLEncoding.EncodeToString(raw)
}

func keyBody(vault, name, kty, crv, n string, enabled bool, ops string) string {
	return fmt.Sprintf(`{"key":{"kid":"%s/keys/%s/0123456789abcdef","kty":"%s","crv":%q,"n":%q,"e":"AQAB","key_ops":%s},`+
		`"attributes":{"enabled":%v,"created":1700000000,"updated":1700000100,"exp":1900000000,"recoveryLevel":"Recoverable+Purgeable"}}`,
		vault, name, kty, crv, n, ops, enabled)
}

func newFixture(t *testing.T) *fixture {
	fx := &fixture{
		arm: newFake(t, armToken), login: newFake(t, ""), vaultA: newFake(t, vaultToken),
		vaultB: newFake(t, vaultToken), evil: newFake(t, ""),
	}
	subs := strings.NewReplacer("{{ARM}}", fx.arm.URL, "{{VAULT_A}}", fx.vaultA.URL, "{{VAULT_B}}", fx.vaultB.URL, "{{EVIL}}", fx.evil.URL)
	for _, f := range []*fake{fx.arm, fx.vaultA, fx.vaultB} {
		f.subs = subs
	}
	fx.evil.set("/", 200, `{}`)

	// Key Vault A: two pages of keys.
	a := fx.vaultA
	a.set("/keys?api-version=7.4", 200, `{"value":[{"kid":"{{SELF}}/keys/rsa-key","attributes":{"enabled":true}},{"kid":"{{SELF}}/keys/ec-key","attributes":{"enabled":false}}],`+
		`"nextLink":"{{SELF}}/keys?api-version=7.4&$skiptoken=page2"}`)
	a.set("/keys?api-version=7.4&$skiptoken=page2", 200, `{"value":[{"kid":"{{SELF}}/keys/hsm-key"},{"kid":"{{SELF}}/keys/denied-key"}],"nextLink":""}`)
	a.set("/keys/rsa-key/", 404, `{}`)
	a.set("/keys/rsa-key", 200, strings.ReplaceAll(keyBody("{{SELF}}", "rsa-key", "RSA", "", fakeN(256), true, `["encrypt","decrypt","wrapKey","unwrapKey"]`), `"crv":""`, `"crv":null`))
	a.set("/keys/ec-key", 200, keyBody("{{SELF}}", "ec-key", "EC", "P-256", "", false, `["sign","verify"]`))
	a.set("/keys/hsm-key", 200, keyBody("{{SELF}}", "hsm-key", "RSA-HSM", "", fakeN(384), true, `["wrapKey","unwrapKey"]`))
	a.set("/keys/denied-key", 403, `{"error":{"code":"Forbidden"}}`)
	rot := func(after string) string {
		return `{"lifetimeActions":[{"trigger":{"timeAfterCreate":"` + after + `"},"action":{"type":"Rotate"}},{"trigger":{"timeBeforeExpiry":"P30D"},"action":{"type":"Notify"}}],"attributes":{"expiryTime":"P2Y"}}`
	}
	a.set("/keys/rsa-key/rotationpolicy", 200, rot("P90D"))
	a.set("/keys/ec-key/rotationpolicy", 200, `{"lifetimeActions":[{"trigger":{"timeBeforeExpiry":"P30D"},"action":{"type":"Notify"}}],"attributes":{"expiryTime":"P2Y"}}`)
	a.set("/keys/hsm-key/rotationpolicy", 200, rot("P1Y"))

	// Key Vault B.
	b := fx.vaultB
	b.set("/keys?api-version=7.4", 200, `{"value":[{"kid":"{{SELF}}/keys/six-month"}]}`)
	b.set("/keys/six-month", 200, keyBody("{{SELF}}", "six-month", "RSA", "", fakeN(512), true, `["sign","verify"]`))
	b.set("/keys/six-month/rotationpolicy", 200, rot("P6M"))

	// Azure Resource Manager.
	m := fx.arm
	m.set("/subscriptions/"+sub, 200, `{"id":"/subscriptions/`+sub+`","subscriptionId":"`+sub+`","displayName":"prod","state":"Enabled"}`)
	m.set("/subscriptions/"+sub+"/providers/Microsoft.KeyVault/vaults?api-version=2022-07-01", 200,
		`{"value":[{"id":"/subscriptions/`+sub+`/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/a","name":"a","location":"eastus","properties":{"vaultUri":"{{VAULT_A}}/","enablePurgeProtection":true}}],`+
			`"nextLink":"{{SELF}}/subscriptions/`+sub+`/providers/Microsoft.KeyVault/vaults?api-version=2022-07-01&$skiptoken=v2"}`)
	m.set("/subscriptions/"+sub+"/providers/Microsoft.KeyVault/vaults?api-version=2022-07-01&$skiptoken=v2", 200,
		`{"value":[{"id":"/subscriptions/`+sub+`/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/b","name":"b","location":"westus","properties":{"vaultUri":"{{VAULT_B}}"}}]}`)

	rg := "/subscriptions/" + sub + "/resourceGroups/rg/providers/"
	storage := "/subscriptions/" + sub + "/providers/Microsoft.Storage/storageAccounts"
	m.set(storage+"?api-version=2023-01-01", 200, `{"value":[{"id":"`+rg+`Microsoft.Storage/storageAccounts/platform","name":"platform","location":"eastus",`+
		`"properties":{"encryption":{"keySource":"Microsoft.Storage","services":{"blob":{"enabled":true}}}}}],`+
		`"nextLink":"{{SELF}}`+storage+`?api-version=2023-01-01&$skiptoken=s2"}`)
	m.set(storage+"?api-version=2023-01-01&$skiptoken=s2", 200, `{"value":[`+
		`{"id":"`+rg+`Microsoft.Storage/storageAccounts/cmk","name":"cmk","location":"eastus","properties":{"encryption":{"keySource":"Microsoft.Keyvault",`+
		`"keyvaultproperties":{"keyname":"rsa-key","keyversion":"0123456789abcdef","keyvaulturi":"{{VAULT_A}}/"}}}},`+
		`{"id":"`+rg+`Microsoft.Storage/storageAccounts/double","name":"double","location":"westus","properties":{"encryption":{"keySource":"Microsoft.Storage","requireInfrastructureEncryption":true}}}]}`)

	des := rg + "Microsoft.Compute/diskEncryptionSets/des1"
	m.set("/subscriptions/"+sub+"/providers/Microsoft.Compute/diskEncryptionSets?api-version=2023-04-02", 200,
		`{"value":[{"id":"`+des+`","name":"des1","location":"eastus","properties":{"encryptionType":"EncryptionAtRestWithCustomerKey",`+
			`"activeKey":{"sourceVault":{"id":"/subscriptions/`+sub+`/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/a"},"keyUrl":"{{VAULT_A}}/keys/rsa-key/0123456789abcdef"}}}]}`)
	disks := "/subscriptions/" + sub + "/providers/Microsoft.Compute/disks"
	m.set(disks+"?api-version=2023-04-02", 200, `{"value":[{"id":"`+rg+`Microsoft.Compute/disks/platform","name":"platform","location":"eastus","properties":{"diskState":"Attached","encryption":{"type":"EncryptionAtRestWithPlatformKey"}}}],`+
		`"nextLink":"{{SELF}}`+disks+`?api-version=2023-04-02&$skiptoken=d2"}`)
	m.set(disks+"?api-version=2023-04-02&$skiptoken=d2", 200, `{"value":[`+
		`{"id":"`+rg+`Microsoft.Compute/disks/cmk","name":"cmk","location":"eastus","properties":{"diskState":"Unattached","encryption":{"type":"EncryptionAtRestWithCustomerKey","diskEncryptionSetId":"`+strings.ToUpper(des)+`"}}},`+
		`{"id":"`+rg+`Microsoft.Compute/disks/orphan","name":"orphan","location":"eastus","properties":{"encryption":{"type":"EncryptionAtRestWithPlatformAndCustomerKeys","diskEncryptionSetId":"`+rg+`Microsoft.Compute/diskEncryptionSets/gone"}}}]}`)

	servers := "/subscriptions/" + sub + "/providers/Microsoft.Sql/servers"
	m.set(servers+"?api-version=2021-11-01", 200, `{"value":[{"id":"`+rg+`Microsoft.Sql/servers/svc","name":"svc","location":"eastus","properties":{"version":"12.0"}},`+
		`{"id":"`+rg+`Microsoft.Sql/servers/byok","name":"byok","location":"westus","properties":{"version":"12.0"}}]}`)
	m.set(rg+"Microsoft.Sql/servers/svc/encryptionProtector/current", 200, `{"kind":"servicemanaged","properties":{"serverKeyType":"ServiceManaged","serverKeyName":"ServiceManaged"}}`)
	m.set(rg+"Microsoft.Sql/servers/byok/encryptionProtector/current", 200, `{"kind":"azurekeyvault","properties":{"serverKeyType":"AzureKeyVault","serverKeyName":"v_six-month_0123","uri":"{{VAULT_B}}/keys/six-month/0123456789abcdef","autoRotationEnabled":true}}`)

	fx.login.set("/tenant-1/oauth2/v2.0/token", 200, `{}`)
	return fx
}

func (fx *fixture) collector(opts Options) *Collector {
	if opts.ARMBase == "" {
		opts.ARMBase = fx.arm.URL
	}
	if opts.LoginBase == "" {
		opts.LoginBase = fx.login.URL
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	opts.AnyVaultHost = true
	c := NewWithOptions(opts)
	c.Now = func() time.Time { return time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC) }
	return c
}

func (fx *fixture) source(vaults ...string) inv.Source {
	if len(vaults) == 0 {
		vaults = []string{fx.vaultA.URL, fx.vaultB.URL}
	}
	return inv.Source{ID: "s", Provider: inv.ProviderAzure, CloudIdentity: sub,
		Scope: inv.SourceScope{SubscriptionID: sub, VaultURLs: vaults}}
}

var tokens = inv.Credentials{Token: vaultToken, ManagementToken: armToken}

func collect(t *testing.T, fx *fixture, src inv.Source) (inv.Result, map[string]inv.Asset) {
	t.Helper()
	res, err := fx.collector(Options{}).Collect(context.Background(), src, tokens)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]inv.Asset{}
	for _, a := range res.Assets {
		by[a.Subtype+"/"+a.Name] = a
	}
	return res, by
}

func serviceErrors(res inv.Result) map[string]string {
	out := map[string]string{}
	for _, e := range res.ServiceErrors {
		out[e.Service] = e.Class
	}
	return out
}

func hasLink(res inv.Result, keyNativeID, nativeID string) bool {
	return slices.ContainsFunc(res.Links, func(l inv.Link) bool {
		return l.Relation == inv.RelProtects && l.From.Kind == inv.KindKey && l.From.NativeID == keyNativeID && l.To.NativeID == nativeID
	})
}

func TestCollectReadsEveryService(t *testing.T) {
	fx := newFixture(t)
	res, by := collect(t, fx, fx.source())
	if len(res.ServiceErrors) != 0 {
		t.Fatalf("service errors: %+v", res.ServiceErrors)
	}
	// 5 keys (two vaults), 3 accounts, 3 disks, 2 servers.
	if len(res.Assets) != 13 {
		t.Fatalf("%d assets", len(res.Assets))
	}
	for _, a := range res.Assets {
		if a.Account != sub {
			t.Errorf("%s account %q", a.NativeID, a.Account)
		}
	}
	rsaKey := fx.vaultA.URL + "/keys/rsa-key"

	// Storage.
	if a := by[SubtypeStorageAccount+"/platform"]; a.Encryption != inv.EncryptionProviderDefault || a.Custody != inv.CustodyProviderManaged || a.Kind != inv.KindResource {
		t.Errorf("platform storage: %+v", a)
	}
	cmk := by[SubtypeStorageAccount+"/cmk"]
	if cmk.Encryption != inv.EncryptionKMS || cmk.Custody != inv.CustodyCustomerManaged || !hasLink(res, rsaKey, cmk.NativeID) {
		t.Errorf("cmk storage: %+v %v", cmk, res.Links)
	}
	if a := by[SubtypeStorageAccount+"/double"]; a.Encryption != inv.EncryptionDSSE || a.Region != "westus" {
		t.Errorf("double storage: %+v", a)
	}

	// Disks: the set's versioned key url resolves to the listed key, whatever
	// the case of the set id.
	if a := by[SubtypeDisk+"/platform"]; a.Encryption != inv.EncryptionProviderDefault || a.Custody != inv.CustodyProviderManaged || a.State != "Attached" {
		t.Errorf("platform disk: %+v", a)
	}
	if a := by[SubtypeDisk+"/cmk"]; a.Encryption != inv.EncryptionKMS || !hasLink(res, rsaKey, a.NativeID) {
		t.Errorf("cmk disk: %+v", a)
	}
	orphan := by[SubtypeDisk+"/orphan"]
	if orphan.Encryption != inv.EncryptionKMS || !slices.Equal(attrList(orphan, "unreadable"), []string{"key"}) {
		t.Errorf("orphan disk: %+v", orphan)
	}
	for _, l := range res.Links {
		if l.To.NativeID == orphan.NativeID {
			t.Errorf("an unresolvable set must not invent a key link: %+v", l)
		}
	}

	// SQL.
	if a := by[SubtypeSQLServer+"/svc"]; a.Encryption != inv.EncryptionProviderDefault || a.Custody != inv.CustodyProviderManaged {
		t.Errorf("svc sql: %+v", a)
	}
	byok := by[SubtypeSQLServer+"/byok"]
	if byok.Encryption != inv.EncryptionKMS || !hasLink(res, fx.vaultB.URL+"/keys/six-month", byok.NativeID) {
		t.Errorf("byok sql: %+v", byok)
	}
}

func attrList(a inv.Asset, name string) []string {
	l, _ := a.Attributes[name].([]string)
	return l
}

func TestKeyDetails(t *testing.T) {
	fx := newFixture(t)
	_, by := collect(t, fx, fx.source())
	judge := func(alg string, bits int, curve string) cryptopolicy.Result {
		return cryptopolicy.Default().Evaluate(alg, cryptopolicy.Parameters{Bits: bits, Curve: curve}, time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC))
	}

	rsa := by[SubtypeKey+"/rsa-key"]
	if rsa.Kind != inv.KindKey || rsa.NativeID != fx.vaultA.URL+"/keys/rsa-key" || rsa.Algorithm != "RSA" || rsa.State != "Enabled" ||
		rsa.Usage != "encrypt,decrypt,wrapKey,unwrapKey" || rsa.Custody != inv.CustodyCustomerManaged {
		t.Errorf("rsa: %+v", rsa)
	}
	// 256 modulus bytes behind a leading zero are a 2048 bit key.
	if want := judge("RSA", 2048, ""); rsa.StrengthBits != want.StrengthBits || rsa.PQCReadiness != want.Quantum || rsa.StrengthBits == 0 {
		t.Errorf("rsa strength %d %q, want %d %q", rsa.StrengthBits, rsa.PQCReadiness, want.StrengthBits, want.Quantum)
	}
	if rsa.RotationEnabled == nil || !*rsa.RotationEnabled || rsa.RotationDays == nil || *rsa.RotationDays != 90 || rsa.Attributes["rotation_period_days"] != 90 {
		t.Errorf("rsa rotation: %+v", rsa)
	}
	if rsa.Attributes["key_id"] != fx.vaultA.URL+"/keys/rsa-key/0123456789abcdef" || rsa.Attributes["location"] != fx.vaultA.URL ||
		rsa.Attributes["created_at"] != "2023-11-14T22:13:20Z" || rsa.Attributes["valid_to"] != "2030-03-17T17:46:40Z" {
		t.Errorf("rsa attributes: %+v", rsa.Attributes)
	}
	// The vault is given in the scope, so ARM never said anything about purge protection.
	if _, ok := rsa.Attributes["purge_protection"]; ok {
		t.Errorf("purge protection invented: %+v", rsa.Attributes)
	}

	ec := by[SubtypeKey+"/ec-key"]
	if ec.Algorithm != "EC-P-256" || ec.State != "Disabled" || ec.StrengthBits != judge("EC-P-256", 0, "P-256").StrengthBits || ec.StrengthBits == 0 {
		t.Errorf("ec: %+v", ec)
	}
	if ec.RotationEnabled == nil || *ec.RotationEnabled || ec.RotationDays != nil {
		t.Errorf("a policy with no Rotate action is rotation off: %+v", ec)
	}
	if _, ok := ec.Attributes["rotation_period_days"]; ok {
		t.Errorf("ec rotation attribute: %+v", ec.Attributes)
	}

	hsm := by[SubtypeKey+"/hsm-key"]
	if hsm.Custody != inv.CustodyHSM || hsm.Algorithm != "RSA-HSM" || hsm.StrengthBits != judge("RSA", 3072, "").StrengthBits || *hsm.RotationDays != 365 {
		t.Errorf("hsm: %+v", hsm)
	}
	six := by[SubtypeKey+"/six-month"]
	if *six.RotationDays != 180 || six.StrengthBits != judge("RSA", 4096, "").StrengthBits {
		t.Errorf("six-month: %+v", six)
	}

	denied := by[SubtypeKey+"/denied-key"]
	if denied.State != inv.StateNotVisible || denied.Algorithm != "" || !slices.Equal(attrList(denied, "unreadable"), []string{"key"}) || denied.PQCReadiness != cryptopolicy.Unknown {
		t.Errorf("denied: %+v", denied)
	}
}

func TestDurationDays(t *testing.T) {
	for in, want := range map[string]int{"P90D": 90, "P6M": 180, "P1Y": 365, "P2W": 14, "P1Y2M3D": 365 + 60 + 3} {
		if got, ok := durationDays(in); !ok || got != want {
			t.Errorf("%s: %d %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "P", "PT1H", "90D", "P0D", "P1.5Y"} {
		if _, ok := durationDays(in); ok {
			t.Errorf("%q parsed", in)
		}
	}
	// Rotate without a time after create is rotation on with no period.
	var p rotationPolicy
	_ = json.Unmarshal([]byte(`{"lifetimeActions":[{"trigger":{"timeBeforeExpiry":"P30D"},"action":{"type":"Rotate"}}]}`), &p)
	if on, days := p.rotation(); !on || days != 0 {
		t.Errorf("%v %d", on, days)
	}
}

func TestCustodyAndKeyNames(t *testing.T) {
	if custodyFor("RSA", "v.managedhsm.azure.net") != inv.CustodyHSM || custodyFor("EC-HSM", "v.vault.azure.net") != inv.CustodyHSM ||
		custodyFor("RSA", "v.vault.azure.net") != inv.CustodyCustomerManaged {
		t.Error("custody")
	}
	for in, want := range map[string]string{
		"https://V.vault.azure.net/keys/k/abc123":  "https://v.vault.azure.net/keys/k",
		"https://v.vault.azure.net/keys/k/":        "https://v.vault.azure.net/keys/k",
		"https://v.vault.azure.net:443/keys/k":     "https://v.vault.azure.net:443/keys/k",
		"https://v.vault.azure.net/keys/Mixed-Key": "https://v.vault.azure.net/keys/Mixed-Key",
	} {
		if got := keyNative(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if rsaBits("!!!") != 0 || rsaBits(fakeN(128)) != 1024 {
		t.Error("rsaBits")
	}
}

func TestVaultsAreDiscoveredThroughARM(t *testing.T) {
	fx := newFixture(t)
	src := fx.source()
	src.Scope.VaultURLs = nil
	src.Scope.Services = []string{"keyvault"}
	res, by := collect(t, fx, src)
	if len(res.ServiceErrors) != 0 || len(res.Assets) != 5 {
		t.Fatalf("%+v %d", res.ServiceErrors, len(res.Assets))
	}
	if by[SubtypeKey+"/rsa-key"].Attributes["purge_protection"] != true {
		t.Errorf("purge protection: %+v", by[SubtypeKey+"/rsa-key"].Attributes)
	}
	if _, ok := by[SubtypeKey+"/six-month"].Attributes["purge_protection"]; ok {
		t.Error("an unreported purge protection must stay unknown")
	}
	paths := map[string]int{}
	for _, r := range fx.arm.requests() {
		paths[r.path]++
	}
	if paths["/subscriptions/"+sub+"/providers/Microsoft.KeyVault/vaults"] != 2 || len(paths) != 1 {
		t.Errorf("arm requests: %v", paths)
	}
}

func TestDiscoveredVaultOutsideAzureIsNeverContacted(t *testing.T) {
	fx := newFixture(t)
	fx.arm.set("/subscriptions/"+sub+"/providers/Microsoft.KeyVault/vaults?api-version=2022-07-01", 200,
		`{"value":[{"properties":{"vaultUri":"https://attacker.example.com"}}]}`)
	src := fx.source()
	src.Scope.VaultURLs = nil
	src.Scope.Services = []string{"keyvault"}
	// The default collector, unlike the fixture's, holds the real host check.
	res, err := NewWithOptions(Options{ARMBase: fx.arm.URL, HTTPClient: &http.Client{}}).Collect(context.Background(), src, tokens)
	if err != nil {
		t.Fatal(err)
	}
	if got := serviceErrors(res); got["keyvault"] != inv.ClassInvalidSource || len(res.Assets) != 0 {
		t.Errorf("%+v", res.ServiceErrors)
	}
}

func TestServicesLimitWhatIsRead(t *testing.T) {
	fx := newFixture(t)
	src := fx.source()
	src.Scope.Services = []string{"sql"}
	res, _ := collect(t, fx, src)
	if len(res.Assets) != 2 || len(fx.vaultA.requests()) != 0 {
		t.Errorf("%d assets, %d vault requests", len(res.Assets), len(fx.vaultA.requests()))
	}
	for _, r := range fx.arm.requests() {
		if !strings.Contains(r.path, "Microsoft.Sql") {
			t.Errorf("unwanted request %s", r.path)
		}
	}
	// Both links point at keys the run never listed; the store holds them as placeholders.
	if len(res.Links) != 1 {
		t.Errorf("links: %+v", res.Links)
	}
}

func TestFailingListIsPartialForThatServiceOnly(t *testing.T) {
	fx := newFixture(t)
	fx.arm.set("/subscriptions/"+sub+"/providers/Microsoft.Storage/storageAccounts?api-version=2023-01-01", 403, `{"error":{"code":"AuthorizationFailed"}}`)
	res, _ := collect(t, fx, fx.source())
	got := serviceErrors(res)
	if len(got) != 1 || got["storage"] != inv.ClassAccessDenied {
		t.Fatalf("%+v", res.ServiceErrors)
	}
	if !res.Partial() || len(res.Assets) != 10 {
		t.Errorf("%d assets", len(res.Assets))
	}
	if d := res.ServiceErrors[0].Detail; !strings.Contains(d, "403") || !strings.Contains(d, "Microsoft.Storage") {
		t.Errorf("detail %q", d)
	}
}

func TestEveryListIsClassified(t *testing.T) {
	for _, c := range []struct {
		status int
		class  string
	}{{401, inv.ClassAccessDenied}, {403, inv.ClassAccessDenied}, {500, inv.ClassInternal}, {429, inv.ClassInternal}} {
		fx := newFixture(t)
		fx.arm.set("/subscriptions/"+sub+"/providers/Microsoft.Sql/servers?api-version=2021-11-01", c.status, `{}`)
		res, _ := collect(t, fx, fx.source())
		if got := serviceErrors(res); len(got) != 1 || got["sql"] != c.class {
			t.Errorf("%d: %+v", c.status, res.ServiceErrors)
		}
	}
}

func TestNextLinkToAnotherHostIsRefused(t *testing.T) {
	fx := newFixture(t)
	storage := "/subscriptions/" + sub + "/providers/Microsoft.Storage/storageAccounts"
	fx.arm.set(storage+"?api-version=2023-01-01", 200, `{"value":[],"nextLink":"{{EVIL}}/steal"}`)
	fx.vaultA.set("/keys?api-version=7.4", 200, `{"value":[],"nextLink":"{{EVIL}}/keys"}`)
	res, _ := collect(t, fx, fx.source())
	got := serviceErrors(res)
	if got["storage"] != inv.ClassUnreachable || got["keyvault"] != inv.ClassUnreachable {
		t.Errorf("%+v", res.ServiceErrors)
	}
	if n := len(fx.evil.requests()); n != 0 {
		t.Errorf("the other host was contacted %d times", n)
	}
	// A key id on another host is refused the same way.
	fx2 := newFixture(t)
	fx2.vaultA.set("/keys?api-version=7.4", 200, `{"value":[{"kid":"{{EVIL}}/keys/x"}]}`)
	res, _ = collect(t, fx2, fx2.source())
	if n := len(fx2.evil.requests()); n != 0 || serviceErrors(res)["keyvault"] != inv.ClassUnreachable {
		t.Errorf("evil %d, %+v", n, res.ServiceErrors)
	}
	// A repeated nextLink ends the walk with an error, not silently.
	fx3 := newFixture(t)
	fx3.arm.set(storage+"?api-version=2023-01-01", 200, `{"value":[],"nextLink":"{{SELF}}`+storage+`?api-version=2023-01-01"}`)
	res, _ = collect(t, fx3, fx3.source())
	if serviceErrors(res)["storage"] == "" {
		t.Errorf("%+v", res.ServiceErrors)
	}
}

func TestOneKeyFailingSkipsTheKeyAndMakesTheRunPartial(t *testing.T) {
	fx := newFixture(t)
	fx.vaultA.set("/keys/ec-key", 500, `{}`)
	res, by := collect(t, fx, fx.source())
	if _, ok := by[SubtypeKey+"/ec-key"]; ok {
		t.Error("a key that failed to read was stored")
	}
	if len(by) != 12 || serviceErrors(res)["keyvault"] != inv.ClassInternal || !res.Partial() {
		t.Errorf("%d assets, %+v", len(by), res.ServiceErrors)
	}
	if _, ok := by[SubtypeKey+"/hsm-key"]; !ok {
		t.Error("the other keys of the vault must survive")
	}
}

func TestRotationPolicyGaps(t *testing.T) {
	fx := newFixture(t)
	fx.vaultA.set("/keys/rsa-key/rotationpolicy", 403, `{}`)
	fx.vaultA.set("/keys/hsm-key/rotationpolicy", 404, `{}`)
	_, by := collect(t, fx, fx.source())
	rsa, hsm := by[SubtypeKey+"/rsa-key"], by[SubtypeKey+"/hsm-key"]
	if rsa.RotationEnabled != nil || !slices.Equal(attrList(rsa, "unreadable"), []string{"rotation"}) {
		t.Errorf("denied rotation: %+v", rsa)
	}
	if hsm.RotationEnabled != nil || hsm.Attributes["unreadable"] != nil {
		t.Errorf("a vault with no policy to read: %+v", hsm)
	}
}

func TestSQLAndDiskGaps(t *testing.T) {
	fx := newFixture(t)
	rg := "/subscriptions/" + sub + "/resourceGroups/rg/providers/"
	fx.arm.set(rg+"Microsoft.Sql/servers/svc/encryptionProtector/current", 403, `{}`)
	fx.arm.set(rg+"Microsoft.Sql/servers/byok/encryptionProtector/current", 500, `{}`)
	fx.arm.set("/subscriptions/"+sub+"/providers/Microsoft.Compute/diskEncryptionSets?api-version=2023-04-02", 403, `{}`)
	res, by := collect(t, fx, fx.source())
	svc := by[SubtypeSQLServer+"/svc"]
	if svc.Encryption != inv.EncryptionUnknown || !slices.Equal(attrList(svc, "unreadable"), []string{"encryption"}) {
		t.Errorf("denied protector: %+v", svc)
	}
	if _, ok := by[SubtypeSQLServer+"/byok"]; ok {
		t.Error("failed server was stored")
	}
	// With the sets unreadable the customer-key disk cannot name its key.
	if d := by[SubtypeDisk+"/cmk"]; !slices.Equal(attrList(d, "unreadable"), []string{"key"}) || d.Encryption != inv.EncryptionKMS {
		t.Errorf("disk: %+v", d)
	}
	if got := serviceErrors(res); got["sql"] != inv.ClassInternal || got["disks"] != inv.ClassAccessDenied || len(got) != 2 {
		t.Errorf("%+v", res.ServiceErrors)
	}
}

func TestOnlyReadsAreRequested(t *testing.T) {
	fx := newFixture(t)
	collect(t, fx, fx.source())
	for name, f := range map[string]*fake{"arm": fx.arm, "a": fx.vaultA, "b": fx.vaultB} {
		for _, r := range f.requests() {
			if r.method != http.MethodGet {
				t.Errorf("%s: %s %s", name, r.method, r.path)
			}
			for _, seg := range strings.Split(strings.ToLower(r.path), "/") {
				if slices.Contains([]string{"secrets", "sign", "verify", "wrapkey", "unwrapkey", "decrypt", "encrypt", "backup", "listkeys"}, seg) {
					t.Errorf("%s asked for %s", name, r.path)
				}
			}
		}
	}
	// Each token went to its own audience only.
	for _, r := range fx.arm.requests() {
		if r.auth != "Bearer "+armToken {
			t.Errorf("arm auth %q", r.auth)
		}
	}
	for _, f := range []*fake{fx.vaultA, fx.vaultB} {
		for _, r := range f.requests() {
			if r.auth != "Bearer "+vaultToken {
				t.Errorf("vault auth %q", r.auth)
			}
		}
	}
}

func TestIdentity(t *testing.T) {
	fx := newFixture(t)
	c := fx.collector(Options{})
	got, err := c.Identity(context.Background(), fx.source(), tokens)
	if err != nil || got != sub {
		t.Fatalf("%q %v", got, err)
	}
	// No credential at all.
	if _, err := c.Identity(context.Background(), fx.source(), inv.Credentials{}); classOf(err) != inv.ClassCredential {
		t.Errorf("%v", err)
	}
	// ARM refusing the token.
	if _, err := c.Identity(context.Background(), fx.source(), inv.Credentials{ManagementToken: "wrong"}); classOf(err) != inv.ClassAccessDenied {
		t.Errorf("%v", err)
	}
	// An answer with no subscription is no identity.
	fx.arm.set("/subscriptions/"+sub, 200, `{}`)
	if _, err := c.Identity(context.Background(), fx.source(), tokens); classOf(err) != inv.ClassIdentity {
		t.Errorf("%v", err)
	}

	env := inv.Source{Provider: inv.ProviderAzure, Scope: inv.SourceScope{FromEnvironment: true, VaultURLs: []string{"https://Corp-Vault.vault.azure.net"}}}
	if got, err := c.Identity(context.Background(), env, inv.Credentials{Token: vaultToken}); err != nil || got != "corp-vault.vault.azure.net" {
		t.Errorf("%q %v", got, err)
	}
	if n := len(fx.arm.requests()); n != 3 {
		t.Errorf("identity of an environment source asked ARM (%d requests)", n)
	}
}

func classOf(err error) string {
	if ce, ok := err.(*inv.ClassedError); ok {
		return ce.Class
	}
	return ""
}

func TestFromEnvironmentReadsOneVaultAndNothingElse(t *testing.T) {
	fx := newFixture(t)
	src := inv.Source{ID: "e", Provider: inv.ProviderAzure, Scope: inv.SourceScope{
		FromEnvironment: true, VaultURLs: []string{fx.vaultA.URL}, Services: []string{"keyvault", "storage", "sql"}}}
	// No HTTPClient: the egress guard must let this loopback http vault through.
	c := NewWithOptions(Options{ARMBase: fx.arm.URL, LoginBase: fx.login.URL})
	res, err := c.Collect(context.Background(), src, inv.Credentials{Token: vaultToken})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.ServiceErrors) != 0 || len(res.Assets) != 4 {
		t.Fatalf("%+v %d", res.ServiceErrors, len(res.Assets))
	}
	if n := len(fx.arm.requests()) + len(fx.login.requests()); n != 0 {
		t.Errorf("resource manager or login contacted %d times", n)
	}
	host := strings.TrimPrefix(fx.vaultA.URL, "http://")
	for _, a := range res.Assets {
		if a.Account != host || a.Kind != inv.KindKey {
			t.Errorf("%+v", a)
		}
	}
	// A from-environment source with no token fails the run.
	if _, err := c.Collect(context.Background(), src, inv.Credentials{}); classOf(err) != inv.ClassCredential {
		t.Errorf("%v", err)
	}
}

func TestEgressGuardStaysOnForTenantSources(t *testing.T) {
	fx := newFixture(t)
	src := fx.source(fx.vaultA.URL)
	src.Scope.Services = []string{"keyvault"}
	// No injected client: a loopback http vault is blocked unless the operator's
	// own from-environment source named it.
	c := NewWithOptions(Options{ARMBase: fx.arm.URL, AnyVaultHost: true})
	res, err := c.Collect(context.Background(), src, tokens)
	if err != nil {
		t.Fatal(err)
	}
	if serviceErrors(res)["keyvault"] != inv.ClassUnreachable || len(fx.vaultA.requests()) != 0 {
		t.Errorf("%+v, %d requests", res.ServiceErrors, len(fx.vaultA.requests()))
	}
}

func TestMissingCredentialFailsTheRun(t *testing.T) {
	fx := newFixture(t)
	if _, err := fx.collector(Options{}).Collect(context.Background(), fx.source(), inv.Credentials{Token: vaultToken}); classOf(err) != inv.ClassCredential {
		t.Errorf("%v", err)
	}
	// A vault token alone reads vaults the source names.
	src := fx.source()
	src.Scope.Services = []string{"keyvault"}
	if _, err := fx.collector(Options{}).Collect(context.Background(), src, inv.Credentials{Token: vaultToken}); classOf(err) != inv.ClassCredential {
		t.Errorf("a tenant source needs its management token for identity: %v", err)
	}
}

func TestResultIsStorable(t *testing.T) {
	fx := newFixture(t)
	res, _ := collect(t, fx, fx.source())
	db, err := sql.Open("sqlite", filepath.Join(t.TempDir(), "c.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store := inv.NewStore(db, false)
	if err := store.EnsureSchema(context.Background()); err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	first, err := store.Apply(context.Background(), inv.Refresh{SourceID: "s", Result: res, At: at})
	if err != nil {
		t.Fatal(err)
	}
	if first.Relations != len(res.Links) || len(res.Links) != 3 {
		t.Errorf("stats %+v for %d links", first, len(res.Links))
	}
	second, err := store.Apply(context.Background(), inv.Refresh{SourceID: "s", Result: res, At: at.Add(time.Hour)})
	if err != nil || second.Added != 0 || second.Retired != 0 {
		t.Errorf("rerun: %+v %v", second, err)
	}
}

func TestNothingSecretIsInTheResult(t *testing.T) {
	fx := newFixture(t)
	res, _ := collect(t, fx, fx.source())
	fx.arm.set("/subscriptions/"+sub+"/providers/Microsoft.Sql/servers?api-version=2021-11-01", 403, `{}`)
	failing, _ := collect(t, fx, fx.source())
	for _, r := range []inv.Result{res, failing} {
		b, _ := json.Marshal(r)
		for _, s := range []string{vaultToken, armToken, clientToken, "Bearer", "BEGIN"} {
			if strings.Contains(string(b), s) {
				t.Errorf("result holds %q", s)
			}
		}
	}
	// The request URL of a failed call names no token either.
	if u, _ := url.Parse(failing.ServiceErrors[0].Detail); u != nil && u.User != nil {
		t.Error("userinfo in detail")
	}
}
