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

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
)

// recorded is one request the fake AWS endpoint saw.
type recorded struct {
	method, path, query, target, owner, body string
}

// wire is a recorded-response AWS endpoint: KMS JSON 1.1 and path-style S3 XML.
type wire struct {
	mu   sync.Mutex
	seen []recorded
	// reply picks the response for a request; a nil return means 200 and "{}".
	reply func(r recorded) (status int, contentType, body string)
}

func (w *wire) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	rec := recorded{r.Method, r.URL.Path, strings.TrimSuffix(strings.SplitN(r.URL.RawQuery, "&", 2)[0], "="), r.Header.Get("X-Amz-Target"), r.Header.Get("X-Amz-Expected-Bucket-Owner"), string(b)}
	w.mu.Lock()
	w.seen = append(w.seen, rec)
	w.mu.Unlock()
	st, ct, body := w.reply(rec)
	rw.Header().Set("Content-Type", ct)
	rw.WriteHeader(st)
	_, _ = rw.Write([]byte(body))
}

const (
	jsonCT = "application/x-amz-json-1.1"
	xmlCT  = "application/xml"
)

func (w *wire) clients(t *testing.T) (*kms.Client, *s3.Client) {
	t.Helper()
	srv := httptest.NewServer(w)
	t.Cleanup(srv.Close)
	cfg := sdk.Config{
		Region:           "us-east-1",
		BaseEndpoint:     sdk.String(srv.URL),
		Credentials:      credentials.NewStaticCredentialsProvider("AKIAEXAMPLE", marker, ""),
		RetryMaxAttempts: 1,
		HTTPClient:       srv.Client(),
	}
	return kms.NewFromConfig(cfg), s3.NewFromConfig(cfg, func(o *s3.Options) { o.UsePathStyle = true })
}

func TestSDKWriterRecordedResponses(t *testing.T) {
	w := &wire{reply: func(r recorded) (int, string, string) {
		switch {
		case strings.HasSuffix(r.target, "GetKeyRotationStatus"):
			return 200, jsonCT, `{"KeyId":"k","KeyRotationEnabled":true,"RotationPeriodInDays":365,"NextRotationDate":1.8e9}`
		case r.method == "GET" && r.query == "encryption":
			return 200, xmlCT, `<ServerSideEncryptionConfiguration><Rule><ApplyServerSideEncryptionByDefault><SSEAlgorithm>AES256</SSEAlgorithm></ApplyServerSideEncryptionByDefault><BucketKeyEnabled>true</BucketKeyEnabled><BlockedEncryptionTypes><EncryptionType>SSE-C</EncryptionType></BlockedEncryptionTypes></Rule></ServerSideEncryptionConfiguration>`
		}
		return 200, jsonCT, `{}`
	}}
	k, s := w.clients(t)
	cl := NewSDKWriter(k, s, "123456789012")
	ctx := context.Background()

	if st, err := cl.CurrentRotation(ctx, keyARN); err != nil || st != (RotationState{Enabled: true, PeriodDays: 365, NextDatePresent: true}) {
		t.Fatalf("rotation read: %+v %v", st, err)
	}
	if err := cl.TurnOnRotation(ctx, keyARN, 180); err != nil {
		t.Fatal(err)
	}
	if err := cl.TurnOffRotation(ctx, keyARN); err != nil {
		t.Fatal(err)
	}
	cur, err := cl.CurrentBucketDefault(ctx, bucket)
	if err != nil || !encEqual(cur, BucketEncryption{Algorithm: algAES, BucketKey: true, BlockedTypes: []string{"SSE-C"}}) {
		t.Fatalf("bucket read: %+v %v", cur, err)
	}
	want := BucketEncryption{Algorithm: algKMS, KeyARN: key2ARN, BucketKey: true, BlockedTypes: []string{"SSE-C"}}
	if err := cl.ReplaceBucketDefault(ctx, bucket, want); err != nil {
		t.Fatal(err)
	}

	byOp := map[string]recorded{}
	for _, r := range w.seen {
		op := r.target
		if op == "" {
			op = r.method + " " + r.query
		}
		byOp[op[strings.LastIndex(op, ".")+1:]] = r
	}
	en := byOp["EnableKeyRotation"]
	if !strings.Contains(en.body, `"RotationPeriodInDays":180`) || !strings.Contains(en.body, keyARN) {
		t.Errorf("enable body: %s", en.body)
	}
	if _, ok := byOp["DisableKeyRotation"]; !ok {
		t.Error("no DisableKeyRotation call")
	}
	put := byOp["PUT encryption"]
	for _, frag := range []string{"<SSEAlgorithm>aws:kms</SSEAlgorithm>", "<KMSMasterKeyID>" + key2ARN + "</KMSMasterKeyID>", "<BucketKeyEnabled>true</BucketKeyEnabled>", "<EncryptionType>SSE-C</EncryptionType>"} {
		if !strings.Contains(put.body, frag) {
			t.Errorf("put body lacks %s: %s", frag, put.body)
		}
	}
	if put.owner != "123456789012" || byOp["GET encryption"].owner != "123456789012" {
		t.Errorf("expected-bucket-owner not sent: %q %q", put.owner, byOp["GET encryption"].owner)
	}
	for _, r := range w.seen {
		if strings.Contains(r.body, marker) || strings.Contains(r.path+r.query, marker) {
			t.Errorf("credential in a request body or url: %s", r.target)
		}
	}
}

func TestSDKErrorClassesDropProviderMessages(t *testing.T) {
	cases := []struct {
		name   string
		status int
		ct     string
		body   string
		want   error
	}{
		{"kms access denied", 400, jsonCT, `{"__type":"AccessDeniedException","message":"` + marker + `"}`, ErrAccessDenied},
		{"kms throttle", 400, jsonCT, `{"__type":"ThrottlingException","message":"` + marker + `"}`, ErrThrottled},
		{"kms disabled key", 400, jsonCT, `{"__type":"DisabledException","message":"` + marker + `"}`, ErrKeyUnusable},
		{"kms revoked", 400, jsonCT, `{"__type":"UnrecognizedClientException","message":"` + marker + `"}`, ErrCredentialRejected},
		{"kms unknown code", 500, jsonCT, `{"__type":"InternalFailure","message":"` + marker + `"}`, ErrProvider},
	}
	for _, c := range cases {
		w := &wire{reply: func(recorded) (int, string, string) { return c.status, c.ct, c.body }}
		k, s := w.clients(t)
		err := NewSDKWriter(k, s, "1").TurnOnRotation(context.Background(), keyARN, 365)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: got %v", c.name, err)
		}
		var ae smithy.APIError
		if errors.As(err, &ae) || strings.Contains(err.Error(), marker) {
			t.Errorf("%s: provider error or message kept: %v", c.name, err)
		}
	}
	s3cases := map[string]error{
		"AccessDenied": ErrAccessDenied, "ExpiredToken": ErrCredentialRejected, "InvalidAccessKeyId": ErrCredentialRejected,
		"SlowDown": ErrThrottled, "NoSuchBucket": ErrNotFound, "InternalError": ErrProvider,
	}
	for code, want := range s3cases {
		w := &wire{reply: func(recorded) (int, string, string) {
			return 400, xmlCT, `<Error><Code>` + code + `</Code><Message>` + marker + `</Message></Error>`
		}}
		k, s := w.clients(t)
		err := NewSDKWriter(k, s, "1").ReplaceBucketDefault(context.Background(), bucket, BucketEncryption{Algorithm: algAES})
		if !errors.Is(err, want) || strings.Contains(err.Error(), marker) {
			t.Errorf("s3 %s: %v", code, err)
		}
		// The action layer maps and scrubs the same way.
		if got := scrub("call", err); !errors.Is(got, want) || strings.Contains(got.Error(), marker) {
			t.Errorf("s3 %s scrub: %v", code, got)
		}
	}
}

func TestSDKReader(t *testing.T) {
	w := &wire{reply: func(r recorded) (int, string, string) {
		switch {
		case strings.HasSuffix(r.target, "DescribeKey"):
			return 200, jsonCT, `{"KeyMetadata":{"Arn":"` + keyARN + `","KeyId":"k","KeyState":"Enabled","KeySpec":"SYMMETRIC_DEFAULT","KeyUsage":"ENCRYPT_DECRYPT","Origin":"AWS_KMS","KeyManager":"CUSTOMER","MultiRegion":true,"MultiRegionConfiguration":{"MultiRegionKeyType":"REPLICA"}}}`
		case strings.HasSuffix(r.target, "GetKeyPolicy"):
			return 200, jsonCT, `{"Policy":"{\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":{\"AWS\":\"arn:aws:iam::123456789012:root\"},\"Action\":\"kms:*\",\"Resource\":\"*\"}]}"}`
		case strings.HasSuffix(r.target, "ListGrants"):
			return 200, jsonCT, `{"Grants":[{"Operations":["Decrypt"]},{"Operations":["GenerateDataKey"]}],"Truncated":false}`
		case r.query == "location":
			return 200, xmlCT, `<LocationConstraint>eu-west-1</LocationConstraint>`
		}
		return 200, jsonCT, `{}`
	}}
	k, s := w.clients(t)
	rd := NewSDKReader(k, s)
	ctx := context.Background()
	kd, err := rd.KeyDetails(ctx, keyARN)
	if err != nil || kd.Manager != "CUSTOMER" || kd.Spec != "SYMMETRIC_DEFAULT" || !kd.MultiRegionCopy || kd.State != "Enabled" {
		t.Fatalf("details: %+v %v", kd, err)
	}
	if rg, err := rd.BucketRegionOf(ctx, bucket); err != nil || rg != "eu-west-1" {
		t.Fatalf("region: %q %v", rg, err)
	}
	// Policy names only the account root; the grant with GenerateDataKey confirms.
	if u, err := rd.WritersCanUse(ctx, keyARN); err != nil || u != KeyUseConfirmed {
		t.Fatalf("writers: %v %v", u, err)
	}
}

func TestPolicyNamesS3(t *testing.T) {
	for doc, want := range map[string]bool{
		`{"Statement":[{"Effect":"Allow","Principal":{"Service":"s3.amazonaws.com"},"Action":"kms:GenerateDataKey*"}]}`: true,
		`{"Statement":{"Effect":"Allow","Principal":{"Service":["s3.amazonaws.com"]},"Action":"kms:*"}}`:                true,
		`{"Statement":[{"Effect":"Deny","Principal":{"Service":"s3.amazonaws.com"},"Action":"kms:*"}]}`:                 false,
		`{"Statement":[{"Effect":"Allow","Principal":{"AWS":"*"},"Action":"kms:*"}]}`:                                   false,
		`not json`: false,
	} {
		if got := policyNamesS3(doc); got != want {
			t.Errorf("%s: got %v", doc, got)
		}
	}
}
