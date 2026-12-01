// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package gcp

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
)

// The bodies below are written from the published Google REST references
// (cloudkms v1, storage v1, compute v1, bigquery v2, sqladmin v1, cloudresourcemanager v3).
// They have not been compared with a live response: that proof needs a Google
// Cloud account (see docs/board/specs/W41-06.md).

const (
	project = "kk-test-proj"
	token   = "ya29.SENTINEL-access-token"

	ringGlobal = "projects/kk-test-proj/locations/global/keyRings/app"
	ringEast   = "projects/kk-test-proj/locations/us-east1/keyRings/data"
	ringEast2  = "projects/kk-test-proj/locations/us-east1/keyRings/more"

	keySym      = ringGlobal + "/cryptoKeys/sym"
	keyEC       = ringGlobal + "/cryptoKeys/sign-ec"
	keyExternal = ringEast + "/cryptoKeys/ekm"
	keyImported = ringEast + "/cryptoKeys/imported"
	keyMAC      = ringEast2 + "/cryptoKeys/mac"
	keyHSM      = ringEast2 + "/cryptoKeys/hsm-sym"
)

var testNow = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

// fixture plays every Google API the collector reads.
type fixture struct {
	srv *httptest.Server

	mu     sync.Mutex
	calls  []string // "METHOD path?query"
	auth   map[string]bool
	status map[string]int // path prefix -> forced status
	wantTk string
	hang   string // path prefix that never answers
	evil   string // host a hostile response points at
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{auth: map[string]bool{}, status: map[string]int{}, wantTk: token}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fixture) options() Options {
	b := f.srv.URL
	return Options{KMSBase: b, StorageBase: b, ComputeBase: b, BigQueryBase: b, SQLBase: b, CRMBase: b,
		TokenURL: b + "/token", HTTPClient: f.srv.Client()}
}

func (f *fixture) collector() *Collector {
	return &Collector{Options: f.options(), Now: func() time.Time { return testNow }}
}

func (f *fixture) paths() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]string, len(f.calls))
	copy(out, f.calls)
	return out
}

func (f *fixture) called(sub string) bool {
	for _, c := range f.paths() {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func reply(w http.ResponseWriter, body string) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(body))
}

func (f *fixture) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.RequestURI())
	if r.URL.Path != "/token" {
		f.auth[r.Header.Get("Authorization")] = true
	}
	var forced int
	for prefix, code := range f.status {
		if strings.HasPrefix(r.URL.Path, prefix) {
			forced = code
		}
	}
	hang := f.hang != "" && strings.HasPrefix(r.URL.Path, f.hang)
	f.mu.Unlock()

	if hang {
		<-r.Context().Done()
		return
	}
	if forced != 0 {
		w.WriteHeader(forced)
		reply(w, `{"error":{"code":1,"message":"echo `+token+`"}}`)
		return
	}
	if r.URL.Path != "/token" && r.Header.Get("Authorization") != "Bearer "+f.wantTk {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	page := r.URL.Query().Get("pageToken")
	p := r.URL.Path
	switch {
	case p == "/v3/projects/"+project:
		reply(w, `{"name":"projects/123456789","projectId":"`+project+`","state":"ACTIVE","displayName":"kk"}`)

	case p == "/v1/projects/"+project+"/locations":
		if page == "" {
			reply(w, `{"locations":[{"name":"projects/`+project+`/locations/global","locationId":"global"}],"nextPageToken":"loc2"}`)
		} else {
			reply(w, `{"locations":[{"name":"projects/`+project+`/locations/us-east1","locationId":"us-east1"},{"locationId":"../evil"}]}`)
		}
	case p == "/v1/projects/"+project+"/locations/global/keyRings":
		reply(w, `{"keyRings":[{"name":"`+ringGlobal+`","createTime":"2026-01-01T00:00:00Z"}],"totalSize":1}`)
	case p == "/v1/projects/"+project+"/locations/us-east1/keyRings":
		if page == "" {
			reply(w, `{"keyRings":[{"name":"`+ringEast+`"}],"nextPageToken":"ring2"}`)
		} else {
			reply(w, `{"keyRings":[{"name":"`+ringEast2+`"},{"name":"projects/other/../x"}]}`)
		}

	case p == "/v1/"+ringGlobal+"/cryptoKeys":
		if page == "" {
			reply(w, `{"cryptoKeys":[{"name":"`+keySym+`","primary":{"name":"`+keySym+`/cryptoKeyVersions/3","state":"ENABLED","protectionLevel":"SOFTWARE"},
"purpose":"ENCRYPT_DECRYPT","createTime":"2026-01-02T03:04:05.678Z","nextRotationTime":"2027-01-01T00:00:00Z","rotationPeriod":"7776000s",
"versionTemplate":{"protectionLevel":"SOFTWARE","algorithm":"GOOGLE_SYMMETRIC_ENCRYPTION"},"labels":{"team":"x"}}],"nextPageToken":"k2"}`)
		} else {
			reply(w, `{"cryptoKeys":[{"name":"`+keyEC+`","purpose":"ASYMMETRIC_SIGN","createTime":"2026-02-02T00:00:00Z",
"versionTemplate":{"protectionLevel":"HSM","algorithm":"EC_SIGN_P256_SHA256"}}],"totalSize":2}`)
		}
	case p == "/v1/"+ringEast+"/cryptoKeys":
		reply(w, `{"cryptoKeys":[
{"name":"`+keyExternal+`","purpose":"ENCRYPT_DECRYPT","versionTemplate":{"protectionLevel":"EXTERNAL","algorithm":"EXTERNAL_SYMMETRIC_ENCRYPTION"}},
{"name":"`+keyImported+`","purpose":"ASYMMETRIC_DECRYPT","importOnly":true,"versionTemplate":{"protectionLevel":"SOFTWARE","algorithm":"RSA_DECRYPT_OAEP_2048_SHA256"}}]}`)
	case p == "/v1/"+ringEast2+"/cryptoKeys":
		reply(w, `{"cryptoKeys":[
{"name":"`+keyMAC+`","purpose":"MAC","versionTemplate":{"protectionLevel":"SOFTWARE","algorithm":"HMAC_SHA256"}},
{"name":"`+keyHSM+`","purpose":"ENCRYPT_DECRYPT","rotationPeriod":"2592000s","versionTemplate":{"protectionLevel":"HSM","algorithm":"GOOGLE_SYMMETRIC_ENCRYPTION"}}]}`)

	case p == "/storage/v1/b":
		if r.URL.Query().Get("project") != project {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if page == "" {
			reply(w, `{"kind":"storage#buckets","items":[{"kind":"storage#bucket","name":"plain-bucket","location":"US","storageClass":"STANDARD","timeCreated":"2026-03-01T00:00:00.000Z"}],"nextPageToken":"b2"}`)
		} else {
			reply(w, `{"kind":"storage#buckets","items":[{"name":"cmek-bucket","location":"US-EAST1","storageClass":"NEARLINE",
"encryption":{"defaultKmsKeyName":"`+keySym+`/cryptoKeyVersions/3"}}]}`)
		}

	case p == "/compute/v1/projects/"+project+"/aggregated/disks":
		self := f.srv.URL
		if f.evil != "" {
			self = f.evil
		}
		if page == "" {
			reply(w, `{"kind":"compute#diskAggregatedList","items":{
"zones/us-central1-a":{"disks":[{"name":"boot","selfLink":"`+self+`/compute/v1/projects/`+project+`/zones/us-central1-a/disks/boot","type":"https://www.googleapis.com/compute/v1/projects/`+project+`/zones/us-central1-a/diskTypes/pd-balanced","sizeGb":"50","creationTimestamp":"2026-04-01T00:00:00.000-07:00"}]},
"zones/europe-west1-b":{"disks":[{"name":"data","selfLink":"`+self+`/compute/v1/projects/`+project+`/zones/europe-west1-b/disks/data","sizeGb":"200","diskEncryptionKey":{"kmsKeyName":"`+keyHSM+`/cryptoKeyVersions/1","sha256":"c2hh"}}]},
"zones/asia-east1-a":{"warning":{"code":"NO_RESULTS_ON_PAGE","message":"There are no results for scope"}}},"nextPageToken":"d2"}`)
		} else {
			reply(w, `{"kind":"compute#diskAggregatedList","items":{"zones/us-east1-b":{"disks":[{"name":"scratch","sizeGb":"10"}]}}}`)
		}

	case p == "/bigquery/v2/projects/"+project+"/datasets":
		if page == "" {
			reply(w, `{"kind":"bigquery#datasetList","datasets":[{"id":"`+project+`:plain","datasetReference":{"datasetId":"plain","projectId":"`+project+`"},"location":"US"}],"nextPageToken":"q2"}`)
		} else {
			reply(w, `{"kind":"bigquery#datasetList","datasets":[{"datasetReference":{"datasetId":"cmek_ds","projectId":"`+project+`"}},{"datasetReference":{"datasetId":"hidden_ds","projectId":"`+project+`"}}]}`)
		}
	case p == "/bigquery/v2/projects/"+project+"/datasets/plain":
		reply(w, `{"kind":"bigquery#dataset","datasetReference":{"datasetId":"plain","projectId":"`+project+`"},"location":"US","creationTime":"1767225600000"}`)
	case p == "/bigquery/v2/projects/"+project+"/datasets/cmek_ds":
		reply(w, `{"kind":"bigquery#dataset","datasetReference":{"datasetId":"cmek_ds","projectId":"`+project+`"},"location":"EU","defaultEncryptionConfiguration":{"kmsKeyName":"`+keyMAC+`"}}`)
	case p == "/bigquery/v2/projects/"+project+"/datasets/hidden_ds":
		w.WriteHeader(http.StatusForbidden)

	case p == "/v1/projects/"+project+"/instances":
		if page == "" {
			reply(w, `{"kind":"sql#instancesList","items":[{"name":"pg-plain","region":"us-central1","databaseVersion":"POSTGRES_15","state":"RUNNABLE"}],"nextPageToken":"s2"}`)
		} else {
			reply(w, `{"kind":"sql#instancesList","items":[{"name":"pg-cmek","region":"europe-west1","databaseVersion":"MYSQL_8_0","state":"RUNNABLE",
"diskEncryptionConfiguration":{"kind":"sql#diskEncryptionConfiguration","kmsKeyName":"`+keyHSM+`"},
"diskEncryptionStatus":{"kind":"sql#diskEncryptionStatus","kmsKeyVersionName":"`+keyHSM+`/cryptoKeyVersions/2"}}]}`)
		}
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func source() inv.Source {
	return inv.Source{ID: "s", Provider: inv.ProviderGCP, Name: "gcp", CredentialRef: "c", Scope: inv.SourceScope{ProjectID: project}}
}

func tokenCreds() inv.Credentials { return inv.Credentials{Token: token} }

func byNative(t *testing.T, res inv.Result, kind, native string) inv.Asset {
	t.Helper()
	for _, a := range res.Assets {
		if a.Kind == kind && a.NativeID == native {
			return a
		}
	}
	t.Fatalf("no %s %q in %d assets", kind, native, len(res.Assets))
	return inv.Asset{}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
