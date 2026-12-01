// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	inv "kryptkeeper/internal/cryptoinventory"
)

// A stand-in endpoint speaking enough of STS and SQS to check where the real
// SDK clients send requests and what they sign them with.

type wire struct {
	mu   sync.Mutex
	seen []string // target + host
	auth []string
}

func (w *wire) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	target := r.Header.Get("X-Amz-Target")
	if target == "" {
		target = string(body)
	}
	w.mu.Lock()
	w.seen = append(w.seen, target+" @ "+r.Host)
	w.auth = append(w.auth, r.Header.Get("Authorization"))
	w.mu.Unlock()
	switch {
	case strings.Contains(target, "GetCallerIdentity"):
		rw.Header().Set("Content-Type", "text/xml")
		_, _ = io.WriteString(rw, `<GetCallerIdentityResponse><GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`)
	case target == "AmazonSQS.ListQueues":
		rw.Header().Set("Content-Type", "application/x-amz-json-1.0")
		_, _ = io.WriteString(rw, `{"QueueUrls":["https://sqs.us-east-1.amazonaws.com/123456789012/orders"]}`)
	case target == "AmazonSQS.GetQueueAttributes":
		rw.Header().Set("Content-Type", "application/x-amz-json-1.0")
		_, _ = io.WriteString(rw, `{"Attributes":{"QueueArn":"arn:aws:sqs:us-east-1:123456789012:orders","SqsManagedSseEnabled":"true"}}`)
	default:
		rw.WriteHeader(http.StatusBadRequest)
	}
}

func wireSource(endpoint string) inv.Source {
	return inv.Source{ID: "s", Provider: inv.ProviderAWS, CredentialRef: "c", EndpointURL: endpoint,
		Scope: inv.SourceScope{Regions: []string{"us-east-1"}, Services: []string{"sqs"}}}
}

func TestCustomEndpointReceivesEveryRequest(t *testing.T) {
	// A hub environment pointing elsewhere must not reach a tenant's source.
	t.Setenv("AWS_ENDPOINT_URL", "http://elsewhere.invalid")
	t.Setenv("AWS_ENDPOINT_URL_SQS", "http://elsewhere.invalid")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAFROMTHEHUBENV0000") // secret-scan:allow placeholder, not a key
	t.Setenv("AWS_SECRET_ACCESS_KEY", "hub")
	w := &wire{}
	srv := httptest.NewServer(w)
	defer srv.Close()
	res, err := New().Collect(context.Background(), wireSource(srv.URL),
		inv.Credentials{AccessKeyID: "source-key", SecretAccessKey: "source-secret"})
	if err != nil || res.Partial() || len(res.Assets) != 1 || res.Assets[0].Encryption != inv.EncryptionProviderDefault {
		t.Fatalf("collect: %v %+v", err, res)
	}
	host := strings.TrimPrefix(srv.URL, "http://")
	var attrs bool
	for _, s := range w.seen {
		if !strings.HasSuffix(s, "@ "+host) {
			t.Errorf("request left the endpoint: %s", s)
		}
		attrs = attrs || strings.HasPrefix(s, "AmazonSQS.GetQueueAttributes")
	}
	if !attrs {
		t.Errorf("queue attributes were not read from the endpoint: %v", w.seen)
	}
	for _, a := range w.auth {
		if !strings.Contains(a, "Credential=source-key/") {
			t.Errorf("signed with another identity: %s", a)
		}
	}
}

func TestAmbientIdentityNeverGoesToACustomEndpoint(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAFROMTHEHUBENV0000") // secret-scan:allow placeholder, not a key
	t.Setenv("AWS_SECRET_ACCESS_KEY", "hub")
	w := &wire{}
	srv := httptest.NewServer(w)
	defer srv.Close()
	for name, src := range map[string]inv.Source{
		"no credential":    {Provider: inv.ProviderAWS, EndpointURL: srv.URL, Scope: inv.SourceScope{Regions: []string{"us-east-1"}}},
		"empty credential": wireSource(srv.URL),
	} {
		_, err := New().Identity(context.Background(), src, inv.Credentials{})
		var classed *inv.ClassedError
		if !errors.As(err, &classed) || classed.Class != inv.ClassCredential {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(w.seen) != 0 {
		t.Errorf("requests were sent: %v", w.seen)
	}
}

func TestEgressGuardBlocksMetadataAndStrayLoopback(t *testing.T) {
	creds := inv.Credentials{AccessKeyID: "k", SecretAccessKey: "s"}
	for name, endpoint := range map[string]string{"instance metadata": "http://169.254.169.254", "task metadata": "http://169.254.170.2"} {
		ctx := context.Background()
		_, err := New().Identity(ctx, wireSource(endpoint), creds)
		var classed *inv.ClassedError
		if !errors.As(err, &classed) || classed.Class != inv.ClassUnreachable {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The from-environment source reaches loopback only when the hub's own
	// endpoint variable points there.
	client := httpClient(inv.Source{Scope: inv.SourceScope{FromEnvironment: true}})
	srv := httptest.NewServer(&wire{})
	defer srv.Close()
	if resp, err := client.Get(srv.URL); err == nil {
		_ = resp.Body.Close()
		t.Error("loopback reached without an allowed endpoint")
	}
}
