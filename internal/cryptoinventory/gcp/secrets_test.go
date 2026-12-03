// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"context"
	"encoding/json"

	inv "kryptkeeper/internal/cryptoinventory"
)

// The bodies follow the Secret Manager v1 and GKE v1 references; they are not
// recordings of a live project.

const valueMarker = "SENTINEL-secret-value-do-not-leak"

const (
	secPlain = "projects/123456/secrets/plain"
	secCMEK  = "projects/123456/secrets/cmek"
	secUser  = "projects/123456/secrets/user"
	ringSM   = "projects/kk-test-proj/locations/global/keyRings/sm"
	keySM    = ringSM + "/cryptoKeys/sm-key"
)

type smServer struct {
	*httptest.Server
	mu    sync.Mutex
	calls []string
}

func newSM(t *testing.T) *smServer {
	s := &smServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.calls = append(s.calls, r.Method+" "+r.URL.RequestURI())
		s.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		page := r.URL.Query().Get("pageToken")
		w.Header().Set("Content-Type", "application/json")
		switch p := r.URL.Path; {
		case p == "/v3/projects/"+project:
			_, _ = w.Write([]byte(`{"projectId":"` + project + `"}`))
		case p == "/v1/projects/"+project+"/secrets" && page == "":
			_, _ = w.Write([]byte(`{"secrets":[
{"name":"` + secPlain + `","createTime":"2026-01-01T00:00:00Z","replication":{"automatic":{}},"labels":{"x":"` + valueMarker + `"}},
{"name":"` + secCMEK + `","createTime":"2026-02-01T00:00:00Z","expireTime":"2027-02-01T00:00:00Z","replication":{"automatic":{"customerManagedEncryption":{"kmsKeyName":"` + keySM + `"}}},
"topics":[{"name":"projects/p/topics/t"}],"rotation":{"nextRotationTime":"2026-12-20T00:00:00Z","rotationPeriod":"7776000s"}}],"nextPageToken":"s2","totalSize":3}`))
		case p == "/v1/projects/"+project+"/secrets":
			_, _ = w.Write([]byte(`{"secrets":[
{"name":"` + secUser + `","createTime":"2026-03-01T00:00:00Z","replication":{"userManaged":{"replicas":[
{"location":"us-east1","customerManagedEncryption":{"kmsKeyName":"` + keySM + `/cryptoKeyVersions/2"}},{"location":"europe-west1"}]}}},
{"name":"projects/../evil/secrets/x"}]}`))
		case p == "/v1/"+secPlain+"/versions":
			_, _ = w.Write([]byte(`{"versions":[{"name":"` + secPlain + `/versions/1","createTime":"2026-01-01T00:00:00Z","state":"ENABLED","payload":"` + valueMarker + `"}]}`))
		case p == "/v1/"+secCMEK+"/versions" && page == "":
			_, _ = w.Write([]byte(`{"versions":[{"createTime":"2026-02-01T00:00:00.5Z","state":"DISABLED"}],"nextPageToken":"v2"}`))
		case p == "/v1/"+secCMEK+"/versions":
			_, _ = w.Write([]byte(`{"versions":[{"createTime":"2026-02-01T00:00:00Z","state":"ENABLED"},{"createTime":"2026-01-15T00:00:00Z","state":"DESTROYED","destroyTime":"2026-02-01T00:00:00Z"}]}`))
		case p == "/v1/"+secUser+"/versions":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":{"message":"` + valueMarker + `"}}`))
		case p == "/v1/projects/"+project+"/locations/-/clusters":
			_, _ = w.Write([]byte(`{"clusters":[
{"name":"enc","location":"us-central1","status":"RUNNING","currentMasterVersion":"1.30.2","databaseEncryption":{"state":"ENCRYPTED","keyName":"` + keySM + `","currentState":"CURRENT_STATE_ENCRYPTED"}},
{"name":"plain","location":"us-east1-b","status":"RUNNING","databaseEncryption":{"state":"DECRYPTED"}},
{"name":"bad name","location":"us-east1"}],"missingZones":["europe-west4-a"]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *smServer) collector() *Collector {
	b := s.URL
	return &Collector{Options: Options{KMSBase: b, StorageBase: b, ComputeBase: b, BigQueryBase: b, SQLBase: b, CRMBase: b,
		SecretManagerBase: b, GKEBase: b, HTTPClient: s.Client()}, Now: func() time.Time { return testNow }}
}

func smSource(services ...string) inv.Source {
	src := source()
	src.Scope.Services = services
	return src
}

func TestSecretManagerMetadata(t *testing.T) {
	s := newSM(t)
	res, err := s.collector().Collect(context.Background(), smSource(ServiceSecretManager), tokenCreds())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]inv.Asset{}
	for _, a := range res.Assets {
		by[a.NativeID] = a
	}
	if len(by) != 3 {
		t.Fatalf("%d secrets: %+v", len(by), res.Assets)
	}
	plain, cm, user := by[secPlain], by[secCMEK], by[secUser]
	if plain.Kind != inv.KindSecret || plain.Subtype != SubtypeSecret || plain.Encryption != inv.EncryptionProviderDefault ||
		plain.Attributes["replication"] != "automatic" || plain.Attributes["version_count"] != 1 ||
		plain.Attributes["last_changed_at"] != "2026-01-01T00:00:00Z" || plain.RotationEnabled != nil {
		t.Errorf("plain: %+v", plain)
	}
	if cm.Encryption != inv.EncryptionKMS || cm.Attributes["version_count"] != 3 || cm.Attributes["versions_enabled"] != 1 ||
		cm.Attributes["versions_disabled"] != 1 || cm.Attributes["versions_destroyed"] != 1 ||
		cm.Attributes["latest_enabled_version_at"] != "2026-02-01T00:00:00Z" ||
		// The disabled version is newer by half a second: parsed times, not strings, decide.
		cm.Attributes["last_changed_at"] != "2026-02-01T00:00:00.5Z" ||
		cm.Attributes["topics_count"] != 1 || cm.Attributes["next_rotation_at"] != "2026-12-20T00:00:00Z" ||
		cm.Attributes["expires_at"] != "2027-02-01T00:00:00Z" ||
		cm.RotationEnabled == nil || !*cm.RotationEnabled || cm.RotationDays == nil || *cm.RotationDays != 90 {
		t.Errorf("cmek: %+v", cm)
	}
	if user.Attributes["replication"] != "user_managed" || user.Encryption != inv.EncryptionKMS || user.Attributes["unreadable"] == nil {
		t.Errorf("user: %+v", user)
	}
	keys := 0
	for _, l := range res.Links {
		if l.Relation == inv.RelProtects && l.From.NativeID == keySM {
			keys++
		}
	}
	if keys != 2 {
		t.Errorf("%d key links: %+v", keys, res.Links)
	}
	if res.Partial() {
		t.Errorf("a refused versions list is a fact on the secret, not a failed run: %+v", res.ServiceErrors)
	}
	b, _ := json.Marshal(res)
	if strings.Contains(string(b), valueMarker) {
		t.Error("a payload or label reached the result")
	}
}

func TestSecretManagerNeverAccessesAVersion(t *testing.T) {
	s := newSM(t)
	if _, err := s.collector().Collect(context.Background(), smSource(ServiceSecretManager, ServiceGKE), tokenCreds()); err != nil {
		t.Fatal(err)
	}
	for _, c := range s.calls {
		path := strings.SplitN(strings.TrimPrefix(c, "GET "), "?", 2)[0]
		ok := strings.HasPrefix(c, "GET ") && (path == "/v3/projects/"+project || strings.HasSuffix(path, "/secrets") ||
			strings.HasSuffix(path, "/versions") || strings.HasSuffix(path, "/clusters"))
		if !ok || strings.Contains(c, ":access") || strings.Contains(c, "/versions/") {
			t.Errorf("unexpected request %s", c)
		}
	}
}

func TestSecretManagerAndGKEAreOptIn(t *testing.T) {
	s := newSM(t)
	if _, err := s.collector().Collect(context.Background(), source(), tokenCreds()); err != nil {
		t.Fatal(err)
	}
	for _, c := range s.calls {
		if strings.Contains(c, "/secrets") || strings.Contains(c, "/clusters") {
			t.Errorf("read without being named: %s", c)
		}
	}
}

func TestSecretManagerRefusalIsReported(t *testing.T) {
	s := newSM(t)
	c := s.collector()
	c.Options.SecretManagerBase = s.URL + "/nope"
	res, err := c.Collect(context.Background(), smSource(ServiceSecretManager), tokenCreds())
	if err != nil || !res.Partial() || len(res.Assets) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestGKESecretsEncryption(t *testing.T) {
	s := newSM(t)
	res, err := s.collector().Collect(context.Background(), smSource(ServiceGKE), tokenCreds())
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]inv.Asset{}
	for _, a := range res.Assets {
		by[a.Name] = a
	}
	if len(by) != 2 {
		t.Fatalf("%+v", res.Assets)
	}
	enc, plain := by["enc"], by["plain"]
	if enc.Subtype != SubtypeK8sCluster || enc.Kind != inv.KindResource || enc.Encryption != inv.EncryptionKMS ||
		enc.Attributes["secrets_encryption"] != "kms" || enc.Attributes["kms_key"] != keySM || enc.Attributes["managed"] != true ||
		enc.Attributes["provider"] != "gcp-gke" || enc.Region != "us-central1" {
		t.Errorf("enc: %+v", enc)
	}
	if plain.Encryption != inv.EncryptionNone || plain.Attributes["secrets_encryption"] != "off" || plain.Region != "us-east1" {
		t.Errorf("plain: %+v", plain)
	}
	var linked bool
	for _, l := range res.Links {
		linked = linked || l.Relation == inv.RelProtects && l.From.NativeID == keySM && l.To.NativeID == enc.NativeID
	}
	if !linked {
		t.Errorf("no key link: %+v", res.Links)
	}
	// A zone GKE could not list may hold clusters: the run must not retire them.
	if got := serviceErrors(res); got[ServiceGKE] == "" {
		t.Errorf("missing zones were not reported: %+v", res.ServiceErrors)
	}
}

func serviceErrors(res inv.Result) map[string]string {
	out := map[string]string{}
	for _, e := range res.ServiceErrors {
		out[e.Service] = e.Class
	}
	return out
}
