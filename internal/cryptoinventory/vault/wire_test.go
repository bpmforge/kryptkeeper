// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/egress"
)

// Marker values stand where a real server would hold secrets: each must be
// absent from everything the collector returns.
const (
	tokenMarker    = "hvs.TOKEN-MARKER-0001"
	secretIDMarker = "SECRET-ID-MARKER-0002"
	customMarker   = "CUSTOM-METADATA-MARKER-0003"
	pubKeyMarker   = "PUBLIC-KEY-MARKER-0004"
	auditMarker    = "AUDIT-OPTIONS-MARKER-0005"
	actorMarker    = "ACTOR-MARKER-0006"
	roleMarker     = "role-id-0007"
	bodyMarker     = "ERROR-BODY-MARKER-0008"
)

type reply struct {
	status int
	body   string
}

func ok(body string) reply { return reply{200, body} }

type request struct {
	method, path, token, body string
}

// fakeVault serves recorded-shape responses for exactly the routes it is
// given and records every request, so a test can prove nothing else was asked.
type fakeVault struct {
	*httptest.Server
	mu     sync.Mutex
	routes map[string]reply
	reqs   []request
}

func newFake(t *testing.T, routes map[string]reply) *fakeVault {
	f := &fakeVault{routes: routes}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		f.mu.Lock()
		f.reqs = append(f.reqs, request{r.Method, strings.TrimPrefix(r.URL.Path, "/v1/"), r.Header.Get(tokenHeader), string(body)})
		rep, found := f.routes[r.Method+" "+strings.TrimPrefix(r.URL.Path, "/v1/")]
		f.mu.Unlock()
		if !found {
			// A real server's error document can repeat what was sent.
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"errors":["no route `+bodyMarker+`"]}`)
			return
		}
		w.WriteHeader(rep.status)
		_, _ = io.WriteString(w, rep.body)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeVault) requests() []request {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.reqs)
}

func (f *fakeVault) collector() *Collector {
	return NewWithOptions(Options{HTTPClient: f.Client()})
}

func (f *fakeVault) source(mut func(*inv.Source)) inv.Source {
	s := inv.Source{ID: "s1", Provider: inv.ProviderVault, Name: "vault", EndpointURL: f.URL, CredentialRef: "c1", ScheduleMinutes: 60, Enabled: true}
	if mut != nil {
		mut(&s)
	}
	return s
}

var tokenCreds = inv.Credentials{Token: tokenMarker}

const sealUnsealed = `{"type":"awskms","initialized":true,"sealed":false,"t":1,"n":1,"progress":0,"nonce":"",
 "version":"1.16.2","build_date":"2024-04-22T16:25:54Z","migration":false,"cluster_name":"vault-cluster-1","cluster_id":"3c5b7e2f-0000-4000-8000-000000000001",
 "recovery_seal":true,"storage_type":"raft"}`

// vaultRoutes is a healthy Vault: an auto-unseal server with one KV v2 mount
// of three secrets in nested folders and a transit mount of three keys.
func vaultRoutes() map[string]reply {
	meta := func(cur int, extra string) reply {
		return ok(`{"data":{"cas_required":false,"created_time":"2024-01-02T03:04:05.123456789Z","current_version":` + itoa(cur) + `,
		 "delete_version_after":"0s","max_versions":5,"oldest_version":0,"updated_time":"2025-03-04T05:06:07.5Z",
		 "custom_metadata":{"owner":"` + customMarker + `"},
		 "versions":{"1":{"created_time":"2024-01-02T03:04:05Z","created_by":{"actor":"` + actorMarker + `"},"deletion_time":"","destroyed":false},
		 "2":{"created_time":"2025-03-04T05:06:07Z","deletion_time":"","destroyed":false}` + extra + `}}}`)
	}
	return map[string]reply{
		"GET sys/seal-status":   ok(sealUnsealed),
		"GET sys/key-status":    ok(`{"term":3,"install_time":"2024-05-29T14:50:46.223692553-07:00","encryptions":74718331}`),
		"GET sys/rotate/config": ok(`{"request_id":"r","data":{"max_operations":2000000000,"interval":"4320h","enabled":true}}`),
		"GET sys/audit": ok(`{"file/":{"type":"file","description":"d","options":{"file_path":"/var/log/` + auditMarker + `"}},
		 "syslog/":{"type":"syslog","options":{"tag":"` + auditMarker + `"}},
		 "data":{"file/":{"type":"file","options":{"file_path":"/var/log/` + auditMarker + `"}},"syslog/":{"type":"syslog","options":{"tag":"` + auditMarker + `"}}}}`),
		"GET sys/mounts": ok(`{"data":{"secret/":{"type":"kv","options":{"version":"2"},"seal_wrap":true},
		 "old/":{"type":"kv","options":{"version":"1"}},"transit/":{"type":"transit","options":{}},
		 "cubbyhole/":{"type":"cubbyhole"},"sys/":{"type":"system"}}}`),
		"LIST secret/metadata/":               ok(`{"data":{"keys":["app/","db-password"]}}`),
		"LIST secret/metadata/app/":           ok(`{"data":{"keys":["api-key","nested/"]}}`),
		"LIST secret/metadata/app/nested/":    ok(`{"data":{"keys":["deep"]}}`),
		"GET secret/metadata/db-password":     meta(2, ""),
		"GET secret/metadata/app/api-key":     meta(1, ""),
		"GET secret/metadata/app/nested/deep": meta(3, `,"3":{"created_time":"2025-04-04T00:00:00Z","deletion_time":"2025-04-05T00:00:00Z","destroyed":false}`),
		"LIST transit/keys":                   ok(`{"data":{"keys":["aes-key","rsa-key","sign-key"]}}`),
		"GET transit/keys/aes-key": ok(`{"data":{"type":"aes256-gcm96","deletion_allowed":false,"derived":false,"exportable":false,
		 "allow_plaintext_backup":false,"keys":{"1":1700000000,"2":1710000000},"latest_version":2,"min_decryption_version":1,
		 "min_encryption_version":0,"name":"aes-key","auto_rotate_period":2592000,"supports_encryption":true}}`),
		"GET transit/keys/rsa-key": ok(`{"data":{"type":"rsa-2048","deletion_allowed":true,"exportable":true,"allow_plaintext_backup":true,
		 "keys":{"1":{"creation_time":"2024-06-01T00:00:00Z","name":"rsa-2048","public_key":"-----BEGIN PUBLIC KEY-----\n` + pubKeyMarker + `\n-----END PUBLIC KEY-----\n"}},
		 "latest_version":1,"min_decryption_version":1,"min_encryption_version":0,"auto_rotate_period":0}}`),
		"GET transit/keys/sign-key": ok(`{"data":{"type":"ed25519","exportable":false,"keys":{"1":{"creation_time":"2024-07-01T00:00:00Z","public_key":"` + pubKeyMarker + `"},
		 "2":{"creation_time":"2024-08-01T00:00:00Z","public_key":"` + pubKeyMarker + `"}},"latest_version":2,"auto_rotate_period":0}}`),
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

// allowedRequests is written out longhand, not derived from allowlist.go, so
// a mistake there cannot excuse itself.
func assertOnlyReads(t *testing.T, f *fakeVault, extra ...string) {
	t.Helper()
	ok := map[string]bool{
		"GET sys/seal-status": true, "GET sys/key-status": true, "GET sys/rotate/config": true, "GET sys/audit": true, "GET sys/mounts": true,
		"LIST secret/metadata/": true, "LIST secret/metadata/app/": true, "LIST secret/metadata/app/nested/": true,
		"GET secret/metadata/db-password": true, "GET secret/metadata/app/api-key": true, "GET secret/metadata/app/nested/deep": true,
		"LIST transit/keys": true, "GET transit/keys/aes-key": true, "GET transit/keys/rsa-key": true, "GET transit/keys/sign-key": true,
		"POST auth/approle/login": true,
	}
	for _, e := range extra {
		ok[e] = true
	}
	for _, r := range f.requests() {
		if !ok[r.method+" "+r.path] {
			t.Errorf("unexpected request %s %s", r.method, r.path)
		}
		for _, bad := range []string{"/data/", "export", "backup", "encrypt", "decrypt"} {
			if strings.Contains(r.path, bad) {
				t.Errorf("forbidden path %s", r.path)
			}
		}
	}
}

func byNative(res inv.Result) map[string]inv.Asset {
	out := map[string]inv.Asset{}
	for _, a := range res.Assets {
		out[a.Kind+"|"+a.NativeID] = a
	}
	return out
}

func serviceErrors(res inv.Result) map[string]string {
	out := map[string]string{}
	for _, e := range res.ServiceErrors {
		out[e.Service] = e.Class
	}
	return out
}

func assertNoLeak(t *testing.T, v any, markers ...string) {
	t.Helper()
	b, _ := json.Marshal(v)
	for _, m := range append([]string{tokenMarker, secretIDMarker, customMarker, pubKeyMarker, auditMarker, actorMarker, bodyMarker}, markers...) {
		if strings.Contains(string(b), m) {
			t.Errorf("%q reached the output: %s", m, b)
		}
	}
}

func collect(t *testing.T, f *fakeVault, src inv.Source, creds inv.Credentials) inv.Result {
	t.Helper()
	res, err := f.collector().Collect(context.Background(), src, creds)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func TestVaultHealthyServer(t *testing.T) {
	f := newFake(t, vaultRoutes())
	c := f.collector()
	c.Now = func() time.Time { return time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC) }
	res, err := c.Collect(context.Background(), f.source(nil), tokenCreds)
	if err != nil || res.Partial() {
		t.Fatalf("%v %+v", err, res.ServiceErrors)
	}
	assertOnlyReads(t, f)
	assertNoLeak(t, res)

	host := strings.TrimPrefix(f.URL, "http://")
	assets := byNative(res)
	// server + seal placeholder + 3 secrets + 3 keys
	if len(assets) != 8 {
		t.Fatalf("%d assets: %v", len(assets), res.Assets)
	}
	srv := assets[inv.KindResource+"|vault:"+host]
	want := map[string]any{
		"server_kind": "vault", "version": "1.16.2", "seal_type": "awskms", "seal_threshold": 1, "seal_shares": 1, "sealed": false,
		"storage_type": "raft", "keyring_term": 3, "keyring_installed_at": "2024-05-29T21:50:46Z", "keyring_auto_rotate": true,
		"keyring_auto_rotate_days": 180, "audit_devices": 2, "kv2_mounts": 1, "transit_mounts": 1,
	}
	for k, v := range want {
		if srv.Attributes[k] != v {
			t.Errorf("server %s = %v, want %v", k, srv.Attributes[k], v)
		}
	}
	if srv.Subtype != SubtypeServer || srv.Name != host || srv.State != "unsealed" || srv.Account != host {
		t.Errorf("%+v", srv)
	}
	if types, _ := srv.Attributes["audit_device_types"].([]string); !slices.Equal(types, []string{"file", "syslog"}) {
		t.Errorf("audit types %v", srv.Attributes["audit_device_types"])
	}
	if wrapped, _ := srv.Attributes["seal_wrap_mounts"].([]string); !slices.Equal(wrapped, []string{"secret"}) {
		t.Errorf("seal wrap %v", srv.Attributes["seal_wrap_mounts"])
	}
	if _, has := srv.Attributes["unreadable"]; has {
		t.Errorf("nothing was refused: %v", srv.Attributes["unreadable"])
	}

	seal := assets[inv.KindKey+"|seal:"+host]
	if seal.State != inv.StateNotVisible || seal.Subtype != SubtypeSealKey || seal.Custody != inv.CustodyExternal {
		t.Errorf("seal placeholder %+v", seal)
	}

	sec := assets[inv.KindSecret+"|secret/app/nested/deep"]
	if sec.Name != "app/nested/deep" || sec.Subtype != SubtypeKV || sec.State != "deleted" || sec.Attributes["current_version"] != 3 ||
		sec.Attributes["max_versions"] != 5 || sec.Attributes["version_count"] != 3 || sec.Attributes["delete_version_after"] != "0s" ||
		sec.Attributes["created_at"] != "2024-01-02T03:04:05Z" || sec.Attributes["last_changed_at"] != "2025-03-04T05:06:07Z" {
		t.Errorf("secret %+v", sec)
	}
	if got := assets[inv.KindSecret+"|secret/db-password"]; got.State != "active" {
		t.Errorf("state %q", got.State)
	}

	aes := assets[inv.KindKey+"|transit/aes-key"]
	if aes.Algorithm != "AES-256-GCM" || aes.StrengthBits != 256 || aes.RotationEnabled == nil || !*aes.RotationEnabled ||
		aes.RotationDays == nil || *aes.RotationDays != 30 || aes.Attributes["last_rotated_at"] != "2024-03-09T16:00:00Z" ||
		aes.Attributes["exportable"] != false || aes.Subtype != SubtypeTransit {
		t.Errorf("aes %+v %v", aes, aes.Attributes)
	}
	rsa := assets[inv.KindKey+"|transit/rsa-key"]
	if rsa.Algorithm != "RSA-2048" || rsa.StrengthBits != 112 || rsa.RotationEnabled == nil || *rsa.RotationEnabled || rsa.RotationDays != nil ||
		rsa.Attributes["exportable"] != true || rsa.Attributes["allow_plaintext_backup"] != true || rsa.Attributes["deletion_allowed"] != true ||
		rsa.Attributes["last_rotated_at"] != "2024-06-01T00:00:00Z" {
		t.Errorf("rsa %+v %v", rsa, rsa.Attributes)
	}
	ed := assets[inv.KindKey+"|transit/sign-key"]
	if ed.Algorithm != "Ed25519" || ed.Attributes["last_rotated_at"] != "2024-08-01T00:00:00Z" || ed.Attributes["created_at"] != "2024-07-01T00:00:00Z" {
		t.Errorf("ed %+v %v", ed, ed.Attributes)
	}

	// server --protects--> secrets, transit key --stored_in--> server, seal key --protects--> server
	count := map[string]int{}
	for _, l := range res.Links {
		switch {
		case l.From.Kind == inv.KindResource && l.Relation == inv.RelProtects && l.To.Kind == inv.KindSecret && l.From.NativeID == "vault:"+host:
			count["server-protects-secret"]++
		case l.From.Kind == inv.KindKey && l.Relation == inv.RelStoredIn && l.To.Kind == inv.KindResource && l.To.NativeID == "vault:"+host:
			count["key-stored-in-server"]++
		case l.From.NativeID == "seal:"+host && l.Relation == inv.RelProtects && l.To.NativeID == "vault:"+host:
			count["seal-protects-server"]++
		}
	}
	if count["server-protects-secret"] != 3 || count["key-stored-in-server"] != 3 || count["seal-protects-server"] != 1 || len(res.Links) != 7 {
		t.Errorf("links %v of %d", count, len(res.Links))
	}

	// Every authenticated request carried the token; seal-status did not.
	for _, r := range f.requests() {
		wantToken := tokenMarker
		if r.path == "sys/seal-status" {
			wantToken = ""
		}
		if r.token != wantToken {
			t.Errorf("%s %s sent token %q", r.method, r.path, r.token)
		}
	}
}

func TestVaultScopeNamesMountsAndPrefixes(t *testing.T) {
	f := newFake(t, vaultRoutes())
	res := collect(t, f, f.source(func(s *inv.Source) {
		s.Scope = inv.SourceScope{KVMounts: []string{"secret"}, PathPrefixes: []string{"app"}, Services: []string{"kv"}}
	}), tokenCreds)
	if res.Partial() {
		t.Fatalf("%+v", res.ServiceErrors)
	}
	if _, has := byNative(res)[inv.KindKey+"|transit/aes-key"]; has {
		t.Error("transit was read though the scope names only kv")
	}
	for _, r := range f.requests() {
		if strings.HasPrefix(r.path, "transit/") || r.path == "sys/key-status" || r.path == "sys/audit" || r.path == "LIST secret/metadata/" {
			t.Errorf("out of scope request %s %s", r.method, r.path)
		}
	}
	if _, has := byNative(res)[inv.KindSecret+"|secret/db-password"]; has {
		t.Error("a secret outside the prefix was read")
	}
	if len(byNative(res)) != 4 { // server, seal placeholder, 2 secrets under app/
		t.Errorf("%d assets", len(byNative(res)))
	}
}

func TestVaultOptionalReadsRefusedAreUnknown(t *testing.T) {
	routes := vaultRoutes()
	for _, p := range []string{"sys/key-status", "sys/rotate/config", "sys/audit"} {
		routes["GET "+p] = reply{403, `{"errors":["permission denied ` + bodyMarker + `"]}`}
	}
	f := newFake(t, routes)
	res := collect(t, f, f.source(nil), tokenCreds)
	if res.Partial() {
		t.Fatalf("a refused optional read is not a failed run: %+v", res.ServiceErrors)
	}
	srv := byNative(res)[inv.KindResource+"|vault:"+strings.TrimPrefix(f.URL, "http://")]
	for _, k := range []string{"keyring_term", "keyring_auto_rotate", "audit_devices", "audit_device_types"} {
		if _, has := srv.Attributes[k]; has {
			t.Errorf("%s is known: %v", k, srv.Attributes[k])
		}
	}
	got, _ := srv.Attributes["unreadable"].([]string)
	if !slices.Equal(got, []string{"key_status", "rotate_config", "audit"}) {
		t.Errorf("unreadable %v", got)
	}
	assertNoLeak(t, res)
}

func TestVaultMountsRefusedWithNoScopeIsPartial(t *testing.T) {
	routes := vaultRoutes()
	routes["GET sys/mounts"] = reply{403, `{}`}
	f := newFake(t, routes)
	res := collect(t, f, f.source(nil), tokenCreds)
	if got := serviceErrors(res); got["server"] != inv.ClassAccessDenied {
		t.Fatalf("%+v", res.ServiceErrors)
	}
	// With the scope naming the mounts the same refusal costs nothing.
	res = collect(t, f, f.source(func(s *inv.Source) {
		s.Scope = inv.SourceScope{KVMounts: []string{"secret"}, TransitMounts: []string{"transit"}}
	}), tokenCreds)
	if res.Partial() || len(byNative(res)) != 8 {
		t.Errorf("%+v %d", res.ServiceErrors, len(byNative(res)))
	}
}

func TestVaultSealedServer(t *testing.T) {
	f := newFake(t, map[string]reply{"GET sys/seal-status": ok(`{"type":"shamir","initialized":true,"sealed":true,"t":3,"n":5,"progress":1,"version":"1.15.0","storage_type":"file"}`)})
	res := collect(t, f, f.source(nil), tokenCreds)
	if len(f.requests()) != 1 {
		t.Errorf("a sealed server was asked more: %v", f.requests())
	}
	if f.requests()[0].token != "" {
		t.Error("the token went to seal-status")
	}
	if !res.Partial() || len(res.Assets) != 1 {
		t.Fatalf("%+v %d", res.ServiceErrors, len(res.Assets))
	}
	a := res.Assets[0]
	if a.State != "sealed" || a.Attributes["sealed"] != true || a.Attributes["seal_threshold"] != 3 || a.Attributes["seal_shares"] != 5 || a.Attributes["storage_type"] != "file" {
		t.Errorf("%+v", a)
	}
}

func TestVaultShamirOneShareAndInmemStorage(t *testing.T) {
	routes := vaultRoutes()
	routes["GET sys/seal-status"] = ok(`{"type":"shamir","initialized":true,"sealed":false,"t":1,"n":1,"version":"1.16.0","storage_type":"inmem"}`)
	f := newFake(t, routes)
	res := collect(t, f, f.source(nil), tokenCreds)
	srv := byNative(res)[inv.KindResource+"|vault:"+strings.TrimPrefix(f.URL, "http://")]
	if srv.Attributes["seal_type"] != "shamir" || srv.Attributes["seal_threshold"] != 1 || srv.Attributes["seal_shares"] != 1 || srv.Attributes["storage_type"] != "inmem" {
		t.Errorf("%v", srv.Attributes)
	}
	for _, a := range res.Assets {
		if a.Subtype == SubtypeSealKey {
			t.Error("a Shamir seal has no seal key to point at")
		}
	}
}

func TestOpenBaoServer(t *testing.T) {
	routes := vaultRoutes()
	routes["GET sys/seal-status"] = ok(`{"type":"shamir","initialized":true,"sealed":false,"t":3,"n":5,"version":"2.1.0","build_date":"2025-01-01T00:00:00Z","storage_type":"raft","cluster_id":"c"}`)
	// OpenBao answers sys/audit and sys/mounts under data only.
	routes["GET sys/audit"] = ok(`{"request_id":"x","data":{"file/":{"type":"file","options":{"file_path":"/` + auditMarker + `"}}}}`)
	f := newFake(t, routes)
	res := collect(t, f, f.source(nil), tokenCreds)
	if res.Partial() {
		t.Fatalf("%+v", res.ServiceErrors)
	}
	srv := byNative(res)[inv.KindResource+"|vault:"+strings.TrimPrefix(f.URL, "http://")]
	if srv.Attributes["audit_devices"] != 1 || srv.Attributes["version"] != "2.1.0" || srv.Attributes["server_kind"] != "unknown" {
		t.Errorf("%v", srv.Attributes)
	}
	assertNoLeak(t, res)
	assertOnlyReads(t, f)
	for in, want := range map[string]string{"1.16.2": "vault", "1.16.2+ent": "vault", "2.0.0": "unknown", "OpenBao 2.0": "openbao", "": "unknown"} {
		if got := serverKind(in); got != want {
			t.Errorf("serverKind(%q) = %q", in, got)
		}
	}
}

func TestVaultSecretCapIsPartial(t *testing.T) {
	f := newFake(t, vaultRoutes())
	res := collect(t, f, f.source(func(s *inv.Source) { s.Scope = inv.SourceScope{MaxSecrets: 2, Services: []string{"kv"}} }), tokenCreds)
	if !res.Partial() || serviceErrors(res)["kv"] != inv.ClassNotSupported {
		t.Fatalf("%+v", res.ServiceErrors)
	}
	n := 0
	for _, a := range res.Assets {
		if a.Kind == inv.KindSecret {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d secrets read under a cap of 2", n)
	}
	if !strings.Contains(res.ServiceErrors[0].Detail, "cap") {
		t.Errorf("%q", res.ServiceErrors[0].Detail)
	}
	// Exactly at the cap is not over it.
	res = collect(t, f, f.source(func(s *inv.Source) { s.Scope = inv.SourceScope{MaxSecrets: 3, Services: []string{"kv"}} }), tokenCreds)
	if res.Partial() {
		t.Errorf("%+v", res.ServiceErrors)
	}
}

func TestVaultUnreadableSecretMakesTheRunPartial(t *testing.T) {
	routes := vaultRoutes()
	routes["GET secret/metadata/app/api-key"] = reply{500, `{"errors":["` + bodyMarker + `"]}`}
	routes["LIST secret/metadata/app/nested/"] = reply{404, `{"errors":[]}`}
	f := newFake(t, routes)
	res := collect(t, f, f.source(nil), tokenCreds)
	if !res.Partial() || serviceErrors(res)["kv"] != inv.ClassUnreachable || len(serviceErrors(res)) != 1 {
		t.Fatalf("%+v", res.ServiceErrors)
	}
	if _, has := byNative(res)[inv.KindSecret+"|secret/app/api-key"]; has {
		t.Error("an unreadable secret was reported")
	}
	if strings.Contains(res.ServiceErrors[0].Detail, bodyMarker) {
		t.Error("a response body reached an error")
	}
	if len(byNative(res)) != 6 { // server, seal key, db-password and the three keys; deep is behind the 404
		t.Errorf("%d assets", len(byNative(res)))
	}
}

func TestVaultRefusesNamesOutsideTheReadableSet(t *testing.T) {
	routes := vaultRoutes()
	routes["LIST secret/metadata/"] = ok(`{"data":{"keys":["db-password","../data/x","a%2Fb","-----BEGIN"]}}`)
	routes["LIST transit/keys"] = ok(`{"data":{"keys":["aes-key","bad/name"]}}`)
	f := newFake(t, routes)
	res := collect(t, f, f.source(nil), tokenCreds)
	if !res.Partial() || serviceErrors(res)["kv"] != inv.ClassNotSupported || serviceErrors(res)["transit"] != inv.ClassNotSupported {
		t.Fatalf("%+v", res.ServiceErrors)
	}
	for _, r := range f.requests() {
		if strings.Contains(r.path, "..") || strings.Contains(r.path, "bad") || strings.Contains(r.path, "%") || strings.Contains(r.path, "BEGIN") {
			t.Errorf("sent %s", r.path)
		}
	}
}

func TestAppRoleLogin(t *testing.T) {
	routes := vaultRoutes()
	routes["POST auth/approle/login"] = ok(`{"auth":{"client_token":"` + tokenMarker + `","lease_duration":3600}}`)
	f := newFake(t, routes)
	creds := inv.Credentials{ClientID: roleMarker, ClientSecret: secretIDMarker}
	res := collect(t, f, f.source(nil), creds)
	if res.Partial() {
		t.Fatalf("%+v", res.ServiceErrors)
	}
	assertOnlyReads(t, f)
	var logins int
	for _, r := range f.requests() {
		if r.method == "POST" {
			logins++
			var body map[string]string
			if json.Unmarshal([]byte(r.body), &body) != nil || body["role_id"] != roleMarker || body["secret_id"] != secretIDMarker || len(body) != 2 {
				t.Errorf("login body %q", r.body)
			}
			if r.token != "" {
				t.Error("a token was sent with the login")
			}
			continue
		}
		if r.path != "sys/seal-status" && r.token != tokenMarker {
			t.Errorf("%s used token %q", r.path, r.token)
		}
	}
	if logins != 1 {
		t.Errorf("%d logins", logins)
	}
	assertNoLeak(t, res, roleMarker)
}

func TestLoginFailuresNameNoSecret(t *testing.T) {
	routes := vaultRoutes()
	routes["POST auth/approle/login"] = reply{400, `{"errors":["invalid secret id ` + secretIDMarker + ` ` + bodyMarker + `"]}`}
	f := newFake(t, routes)
	creds := inv.Credentials{ClientID: roleMarker, ClientSecret: secretIDMarker}
	_, err := f.collector().Collect(context.Background(), f.source(nil), creds)
	var ce *inv.ClassedError
	if !errors.As(err, &ce) || ce.Class != inv.ClassCredential {
		t.Fatalf("%v", err)
	}
	for _, m := range []string{secretIDMarker, bodyMarker, roleMarker} {
		if strings.Contains(err.Error(), m) {
			t.Errorf("error holds %q: %v", m, err)
		}
	}
	for name, c := range map[string]inv.Credentials{"empty": {}, "role only": {ClientID: "r"}, "bad token": {Token: "a b\n"}} {
		if _, err := f.collector().Collect(context.Background(), f.source(nil), c); !errors.As(err, &ce) || ce.Class != inv.ClassCredential {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A refused token is a refused read, not a credential error at login.
	routes = vaultRoutes()
	routes["GET sys/mounts"] = reply{403, `{}`}
	f2 := newFake(t, routes)
	res := collect(t, f2, f2.source(nil), tokenCreds)
	if serviceErrors(res)["server"] != inv.ClassAccessDenied {
		t.Errorf("%+v", res.ServiceErrors)
	}
}

func TestIdentity(t *testing.T) {
	f := newFake(t, vaultRoutes())
	id, err := f.collector().Identity(context.Background(), f.source(nil), inv.Credentials{})
	if err != nil || id != strings.ToLower(strings.TrimPrefix(f.URL, "http://")) {
		t.Fatalf("%q %v", id, err)
	}
	if reqs := f.requests(); len(reqs) != 1 || reqs[0].path != "sys/seal-status" || reqs[0].token != "" {
		t.Errorf("%v", reqs)
	}
	// Anything else on the address is not a Vault.
	other := newFake(t, map[string]reply{"GET sys/seal-status": ok(`{"hello":"world"}`)})
	if _, err := other.collector().Identity(context.Background(), other.source(nil), inv.Credentials{}); err == nil {
		t.Error("a non-Vault answer passed as an identity")
	}
	down := newFake(t, nil)
	_, err = down.collector().Identity(context.Background(), down.source(nil), inv.Credentials{})
	var ce *inv.ClassedError
	if !errors.As(err, &ce) || strings.Contains(err.Error(), bodyMarker) {
		t.Errorf("%v", err)
	}
	if _, err := f.collector().Identity(context.Background(), inv.Source{EndpointURL: "::bad"}, inv.Credentials{}); err == nil {
		t.Error("an unparsable endpoint passed")
	}
}

func TestTheGuardedClientRefusesLoopbackAndPlainHTTP(t *testing.T) {
	f := newFake(t, vaultRoutes())
	_, err := New().Collect(context.Background(), f.source(nil), tokenCreds)
	if err == nil || !errors.Is(err, egress.ErrBlockedDestination) && classify(err, "x") != inv.ClassUnreachable {
		t.Fatalf("the default client reached a loopback http server: %v", err)
	}
	if n := len(f.requests()); n != 0 {
		t.Errorf("%d requests got through", n)
	}
}

func TestRedirectsAreNotFollowed(t *testing.T) {
	var hit bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer other.Close()
	routes := vaultRoutes()
	f := newFake(t, routes)
	f.mu.Lock()
	f.routes["GET sys/mounts"] = reply{307, ""}
	f.mu.Unlock()
	// A client that follows redirects would take the token to `other`; the
	// collector's request returns the 307 as an error instead.
	res := collect(t, f, f.source(nil), tokenCreds)
	if hit || serviceErrors(res)["server"] != inv.ClassUnreachable {
		t.Errorf("hit=%v %+v", hit, res.ServiceErrors)
	}
}

func TestClassify(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		want string
	}{
		"403":      {&httpError{Status: 403}, inv.ClassAccessDenied},
		"401":      {&httpError{Status: 401}, inv.ClassAccessDenied},
		"503":      {&httpError{Status: 503}, inv.ClassUnreachable},
		"timeout":  {context.DeadlineExceeded, inv.ClassTimeout},
		"blocked":  {egress.ErrBlockedDestination, inv.ClassUnreachable},
		"classed":  {&inv.ClassedError{Class: inv.ClassCredential, Err: errors.New("x")}, inv.ClassCredential},
		"fallback": {errors.New("x"), "fallback"},
	} {
		if got := classify(tc.err, "fallback"); got != tc.want {
			t.Errorf("%s: %q", name, got)
		}
	}
	var _ = url.URL{}
}

func TestDecodersKeepOnlyTheNarrowFields(t *testing.T) {
	var k transitKey
	raw := `{"type":"ecdsa-p256","auto_rotate_period":"720h","keys":{"1":{"creation_time":"2024-01-01T00:00:00Z","public_key":"` + pubKeyMarker + `"},"2":1700000000,"3":"junk"}}`
	if err := json.Unmarshal([]byte(raw), &k); err != nil {
		t.Fatal(err)
	}
	if k.AutoRotatePeriod.D != 720*time.Hour || k.Keys["1"].T.Year() != 2024 || k.Keys["2"].T.Unix() != 1700000000 || !k.Keys["3"].T.IsZero() {
		t.Errorf("%+v", k)
	}
	b, _ := json.Marshal(k)
	if strings.Contains(string(b), pubKeyMarker) {
		t.Error("the public key was decoded")
	}
	for in, want := range map[string]time.Duration{`"0s"`: 0, `0`: 0, `3600`: time.Hour, `"90m"`: 90 * time.Minute, `null`: 0, `"x"`: 0} {
		var d flexDuration
		_ = json.Unmarshal([]byte(in), &d)
		if d.D != want {
			t.Errorf("%s -> %v", in, d.D)
		}
	}
	if a, b, u := algorithmFor("rsa-4096"); a != "RSA-4096" || b != 4096 || u == "" {
		t.Errorf("%s %d %s", a, b, u)
	}
	if a, _, _ := algorithmFor("something-new"); a != "something-new" {
		t.Error(a)
	}
}
