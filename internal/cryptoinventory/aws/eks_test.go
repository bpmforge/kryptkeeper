// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	inv "kryptkeeper/internal/cryptoinventory"
)

// The bodies follow the EKS API reference (ListClusters, DescribeCluster);
// they have not been compared with a live account.

const secretMarker = "SENTINEL-secret-value-do-not-leak"

type eksFake struct {
	mu       sync.Mutex
	requests []string
	denyDesc map[string]bool
}

func (f *eksFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/clusters" && r.URL.Query().Get("nextToken") == "":
		_, _ = w.Write([]byte(`{"clusters":["old","byok"],"nextToken":"t2"}`))
	case r.URL.Path == "/clusters":
		_, _ = w.Write([]byte(`{"clusters":["new","hidden","../evil"]}`))
	case r.URL.Path == "/clusters/old":
		_, _ = w.Write([]byte(`{"cluster":{"name":"old","arn":"arn:aws:eks:us-east-1:123456789012:cluster/old","version":"1.27","status":"ACTIVE"}}`))
	case r.URL.Path == "/clusters/new":
		_, _ = w.Write([]byte(`{"cluster":{"name":"new","arn":"arn:aws:eks:us-east-1:123456789012:cluster/new","version":"1.31","status":"ACTIVE"}}`))
	case r.URL.Path == "/clusters/byok":
		_, _ = w.Write([]byte(`{"cluster":{"name":"byok","version":"1.30","certificateAuthority":{"data":"` + secretMarker + `"},
"encryptionConfig":[{"provider":{"keyArn":"` + cmk + `"},"resources":["secrets"]}]}}`))
	case r.URL.Path == "/clusters/hidden":
		w.Header().Set("X-Amzn-Errortype", "AccessDeniedException:http://internal.amazon.com/coral/")
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"` + secretMarker + `"}`))
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

func eksCollector(t *testing.T, f *fake, h http.Handler) (*Collector, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	c := collector(f)
	c.connectEKS = func(context.Context, inv.Source, inv.Credentials, string) (eksAPI, error) {
		base, _ := url.Parse(srv.URL)
		return &eksREST{http: srv.Client(), base: base, region: region,
			creds: credentials.NewStaticCredentialsProvider("AKIATESTONLY", "test-secret", ""), now: c.nowFunc()}, nil
	}
	return c, srv
}

func TestEKSClustersEncryption(t *testing.T) {
	h := &eksFake{}
	c, _ := eksCollector(t, &fake{}, h)
	src := source()
	src.Scope.Services = []string{"kms", "eks"}
	res, err := c.Collect(context.Background(), src, inv.Credentials{})
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]inv.Asset{}
	for _, a := range res.Assets {
		if a.Subtype == SubtypeK8sCluster {
			by[a.Name] = a
		}
	}
	if len(by) != 4 {
		t.Fatalf("%d clusters: %+v", len(by), by)
	}
	for name, want := range map[string]struct{ enc, secrets string }{
		"old":    {inv.EncryptionNone, "off"},
		"new":    {inv.EncryptionProviderDefault, "provider_default"},
		"byok":   {inv.EncryptionKMS, "kms"},
		"hidden": {inv.EncryptionUnknown, "unknown"},
	} {
		a := by[name]
		if a.Kind != inv.KindResource || a.Encryption != want.enc || a.Attributes["secrets_encryption"] != want.secrets ||
			a.Attributes["managed"] != true || a.Attributes["provider"] != "aws-eks" {
			t.Errorf("%s: %+v", name, a)
		}
	}
	if by["byok"].Attributes["kms_key"] != cmk {
		t.Errorf("kms_key %v", by["byok"].Attributes["kms_key"])
	}
	var linked bool
	for _, l := range res.Links {
		if l.Relation == inv.RelProtects && l.To.NativeID == by["byok"].NativeID && l.From.NativeID == cmk {
			linked = true
		}
	}
	if !linked {
		t.Errorf("no key link: %+v", res.Links)
	}
	// One cluster hid its description, which is a fact; the invalid name is a
	// partial run, so nothing is retired.
	if !res.Partial() {
		t.Error("an invalid cluster name left the run complete")
	}
	if b, _ := json.Marshal(res); strings.Contains(string(b), secretMarker) {
		t.Error("a response body reached the result")
	}
	if len(h.requests) != 6 {
		t.Errorf("requests: %v", h.requests)
	}
	for _, r := range h.requests {
		if !strings.HasPrefix(r, "GET /clusters") || strings.Contains(r, "evil") {
			t.Errorf("unexpected request %s", r)
		}
	}
}

func TestEKSIsOptIn(t *testing.T) {
	h := &eksFake{}
	c, _ := eksCollector(t, &fake{}, h)
	if _, err := c.Collect(context.Background(), source(), inv.Credentials{}); err != nil {
		t.Fatal(err)
	}
	if len(h.requests) != 0 {
		t.Errorf("EKS was read without being named: %v", h.requests)
	}
}

func TestEKSRequestsAreSignedForEKS(t *testing.T) {
	var auth, token string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, token = r.Header.Get("Authorization"), r.Header.Get("X-Amz-Security-Token")
		_, _ = w.Write([]byte(`{"clusters":[]}`))
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	api := &eksREST{http: srv.Client(), base: base, region: "eu-west-1",
		creds: credentials.NewStaticCredentialsProvider("AKIATESTONLY", "test-secret", "sess"), now: (&Collector{}).nowFunc()}
	if _, _, err := api.ListClusters(context.Background(), ""); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(auth, "Credential=AKIATESTONLY/") || !strings.Contains(auth, "/eu-west-1/eks/aws4_request") || token != "sess" {
		t.Errorf("auth %q token %q", auth, token)
	}
	if strings.Contains(auth, "test-secret") {
		t.Error("the secret key is in the header")
	}
}

func TestEKSErrorsClassify(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer srv.Close()
	base, _ := url.Parse(srv.URL)
	api := &eksREST{http: srv.Client(), base: base, region: region,
		creds: credentials.NewStaticCredentialsProvider("k", "s", ""), now: (&Collector{}).nowFunc()}
	_, _, err := api.ListClusters(context.Background(), "")
	if !denied(err) || classify(err, inv.ClassInternal) != inv.ClassAccessDenied {
		t.Errorf("%v", err)
	}
	failing := &eksREST{http: srv.Client(), base: base, region: region,
		creds: sdk.CredentialsProviderFunc(func(context.Context) (sdk.Credentials, error) { return sdk.Credentials{}, errors.New("nope") }),
		now:   (&Collector{}).nowFunc()}
	if _, _, err := failing.ListClusters(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "no usable") {
		t.Errorf("%v", err)
	}
}

func TestK8sMinor(t *testing.T) {
	for in, want := range map[string]int{"1.28": 28, "1.31": 31, "1.9": 9} {
		if got, ok := k8sMinor(in); !ok || got != want {
			t.Errorf("%s: %d %v", in, got, ok)
		}
	}
	for _, in := range []string{"", "x", "2.1", "1.x"} {
		if _, ok := k8sMinor(in); ok {
			t.Errorf("%q parsed", in)
		}
	}
	if eksBase("cn-north-1") != "https://eks.cn-north-1.amazonaws.com.cn" || eksBase("us-east-1") != "https://eks.us-east-1.amazonaws.com" {
		t.Error("endpoint")
	}
}

func TestEKSEmptyResourcesDefaultToSecrets(t *testing.T) {
	var c eksCluster
	c.EncryptionConfig = append(c.EncryptionConfig, struct {
		Provider struct {
			KeyARN string `json:"keyArn"`
		} `json:"provider"`
		Resources []string `json:"resources"`
	}{})
	c.EncryptionConfig[0].Provider.KeyARN = cmk
	if c.secretsKey() != cmk {
		t.Error("an empty resources list should count as secrets")
	}
	c.EncryptionConfig[0].Resources = []string{"configmaps"}
	if c.secretsKey() != "" {
		t.Error("a config for other resources is not Secrets encryption")
	}
}

func TestEKSDefaultConnectorUsesTheSourceEndpoint(t *testing.T) {
	h := &eksFake{}
	srv := httptest.NewServer(h)
	defer srv.Close()
	api, err := connectEKS(context.Background(), inv.Source{Provider: inv.ProviderAWS, CredentialRef: "c", EndpointURL: srv.URL,
		Scope: inv.SourceScope{Regions: []string{region}}}, inv.Credentials{AccessKeyID: "k", SecretAccessKey: "s"}, region)
	if err != nil {
		t.Fatal(err)
	}
	names, next, err := api.ListClusters(context.Background(), "")
	if err != nil || len(names) != 2 || next != "t2" {
		t.Fatalf("%v %v %v", names, next, err)
	}
	if _, err := connectEKS(context.Background(), inv.Source{Provider: inv.ProviderAWS, CredentialRef: "c"}, inv.Credentials{}, region); err == nil {
		t.Error("a source with a credential_ref and no keys connected")
	}
}
