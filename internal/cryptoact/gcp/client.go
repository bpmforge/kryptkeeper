// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package gcp holds the Google Cloud action executors of 2.0 (W46-07, D-380,
// D-383): crypto.key.enable_rotation on Cloud KMS and
// crypto.default_encryption.set on Cloud Storage buckets.
// crypto.key.rotate_now is not built (no undo). Every type ships Preview
// until a run on a real account (D-380).
//
// The write client and the read client use different credentials. Errors
// carry short fixed text and never a provider body, a URL or a token.
package gcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"kryptkeeper/internal/cryptoact"
)

// Preview is true: Google actions need an account run before the label goes.
const Preview = true

// Errors. None echoes a provider message.
var (
	ErrAccessDenied      = errors.New("gcp: access denied")
	ErrCredentialRevoked = errors.New("gcp: credential rejected or revoked")
	// ErrThrottled is returned for HTTP 429 and when the client-side KMS
	// write limiter cannot grant a token within its wait budget.
	ErrThrottled = errors.New("gcp: throttled")
	ErrNotFound  = errors.New("gcp: resource not found")
	ErrProvider  = errors.New("gcp: provider error")
	ErrBadName   = errors.New("gcp: resource name is not valid")
	// ErrMetagenerationChanged is a Cloud Storage 412: someone changed the
	// bucket after the plan. It is a precondition failure for the engine.
	ErrMetagenerationChanged = fmt.Errorf("%w: bucket changed since the plan", cryptoact.ErrPrecondition)
)

var (
	keyNameRE    = regexp.MustCompile(`^projects/[a-z0-9:-][a-z0-9:.-]*/locations/[a-z0-9-]+/keyRings/[A-Za-z0-9_-]+/cryptoKeys/[A-Za-z0-9_-]+$`)
	bucketNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,220}[a-z0-9]$`)
)

// TokenSource returns an OAuth access token. It is called per request and
// the token is never stored by this package.
type TokenSource func(ctx context.Context) (string, error)

// --- client-side limiter ---

// Limiter is a token bucket. Cloud KMS meters management writes at 100 tokens
// per minute per project and Region (W46-01 section 4.1). Wait takes a token
// or, when the wait would exceed MaxWait, returns ErrThrottled without taking one.
type Limiter struct {
	mu      sync.Mutex
	tokens  float64
	max     float64
	perSec  float64
	last    time.Time
	maxWait time.Duration
	now     func() time.Time
	sleep   func(ctx context.Context, d time.Duration) error
}

// NewLimiter returns a full bucket of perMinute tokens refilling evenly.
func NewLimiter(perMinute int, maxWait time.Duration) *Limiter {
	l := &Limiter{max: float64(perMinute), tokens: float64(perMinute), perSec: float64(perMinute) / 60, maxWait: maxWait, now: time.Now, sleep: ctxSleep}
	l.last = l.now()
	return l
}

func ctxSleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Wait blocks until a token is available.
func (l *Limiter) Wait(ctx context.Context) error {
	l.mu.Lock()
	now := l.now()
	l.tokens = min(l.max, l.tokens+now.Sub(l.last).Seconds()*l.perSec)
	l.last = now
	var wait time.Duration
	if l.tokens < 1 {
		wait = time.Duration((1 - l.tokens) / l.perSec * float64(time.Second))
		if wait > l.maxWait {
			l.mu.Unlock()
			return ErrThrottled
		}
	}
	l.tokens--
	l.mu.Unlock()
	if wait > 0 {
		return l.sleep(ctx, wait)
	}
	return nil
}

// LimiterSet keeps one Limiter per project and Region.
type LimiterSet struct {
	mu        sync.Mutex
	m         map[string]*Limiter
	perMinute int
	maxWait   time.Duration
}

// NewLimiterSet creates a set whose limiters have the given rate and budget.
func NewLimiterSet(perMinute int, maxWait time.Duration) *LimiterSet {
	return &LimiterSet{m: map[string]*Limiter{}, perMinute: perMinute, maxWait: maxWait}
}

// KMSWriteLimiters is the shared default: 100 writes a minute, waiting up to
// 20 seconds before giving up with ErrThrottled.
var KMSWriteLimiters = NewLimiterSet(100, 20*time.Second)

func (s *LimiterSet) forKey(keyName string) *Limiter {
	parts := strings.Split(keyName, "/") // projects/p/locations/l/...
	id := keyName
	if len(parts) >= 4 {
		id = parts[1] + "/" + parts[3]
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.m[id]
	if !ok {
		l = NewLimiter(s.perMinute, s.maxWait)
		s.m[id] = l
	}
	return l
}

// --- HTTP plumbing ---

type httpBase struct {
	hc    *http.Client
	token TokenSource
	kms   string
	store string
}

func newBase(hc *http.Client, ts TokenSource, kmsBase, storageBase string) httpBase {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	if kmsBase == "" {
		kmsBase = "https://cloudkms.googleapis.com"
	}
	if storageBase == "" {
		storageBase = "https://storage.googleapis.com"
	}
	return httpBase{hc: hc, token: ts, kms: strings.TrimRight(kmsBase, "/"), store: strings.TrimRight(storageBase, "/")}
}

func (b httpBase) do(ctx context.Context, method, rawURL string, body any, out any) error {
	var rdr io.Reader
	if body != nil {
		buf, err := json.Marshal(body)
		if err != nil {
			return ErrProvider
		}
		rdr = bytes.NewReader(buf)
	}
	tok, err := b.token(ctx)
	if err != nil || tok == "" {
		return ErrCredentialRevoked
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return ErrProvider
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := b.hc.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrProvider
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return ErrCredentialRevoked
	case resp.StatusCode == http.StatusForbidden:
		return ErrAccessDenied
	case resp.StatusCode == http.StatusNotFound:
		return ErrNotFound
	case resp.StatusCode == http.StatusPreconditionFailed:
		return ErrMetagenerationChanged
	case resp.StatusCode == http.StatusTooManyRequests:
		return ErrThrottled
	case resp.StatusCode >= 300:
		return fmt.Errorf("%w: HTTP %d", ErrProvider, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return ErrProvider
	}
	return nil
}

// --- Cloud KMS ---

// CryptoKey is the part of a Cloud KMS key the executor uses.
type CryptoKey struct {
	Name             string
	Purpose          string
	RotationPeriod   string // "7776000s"; empty when unset
	NextRotationTime string // RFC 3339; empty when unset
}

func (b httpBase) getKey(ctx context.Context, name string) (CryptoKey, error) {
	if !keyNameRE.MatchString(name) {
		return CryptoKey{}, ErrBadName
	}
	var w struct {
		Name             string `json:"name"`
		Purpose          string `json:"purpose"`
		RotationPeriod   string `json:"rotationPeriod"`
		NextRotationTime string `json:"nextRotationTime"`
	}
	q := url.Values{"fields": {"name,purpose,rotationPeriod,nextRotationTime"}}
	if err := b.do(ctx, http.MethodGet, b.kms+"/v1/"+name+"?"+q.Encode(), nil, &w); err != nil {
		return CryptoKey{}, err
	}
	return CryptoKey{Name: w.Name, Purpose: w.Purpose, RotationPeriod: w.RotationPeriod, NextRotationTime: w.NextRotationTime}, nil
}

func (b httpBase) getBucket(ctx context.Context, name string) (Bucket, error) {
	if !bucketNameRE.MatchString(name) {
		return Bucket{}, ErrBadName
	}
	var w struct {
		Name           string `json:"name"`
		Location       string `json:"location"`
		LocationType   string `json:"locationType"`
		ProjectNumber  string `json:"projectNumber"`
		Metageneration string `json:"metageneration"`
		Encryption     *struct {
			DefaultKmsKeyName string `json:"defaultKmsKeyName"`
		} `json:"encryption"`
	}
	q := url.Values{"fields": {"name,location,locationType,projectNumber,metageneration,encryption"}}
	if err := b.do(ctx, http.MethodGet, b.store+"/storage/v1/b/"+url.PathEscape(name)+"?"+q.Encode(), nil, &w); err != nil {
		return Bucket{}, err
	}
	var mg int64
	if _, err := fmt.Sscan(w.Metageneration, &mg); err != nil || mg <= 0 {
		return Bucket{}, ErrProvider
	}
	bk := Bucket{Name: w.Name, Location: w.Location, LocationType: w.LocationType, ProjectNumber: w.ProjectNumber, Metageneration: mg}
	if w.Encryption != nil {
		bk.DefaultKmsKeyName = w.Encryption.DefaultKmsKeyName
	}
	return bk, nil
}

// Bucket is the part of a Cloud Storage bucket the executor uses.
type Bucket struct {
	Name              string
	Location          string
	LocationType      string // region, dual-region or multi-region
	ProjectNumber     string
	Metageneration    int64
	DefaultKmsKeyName string
}

// Writer is the write-credential client. Its methods are called only from an
// Action (tree-walk test).
type Writer struct {
	httpBase
	limiters *LimiterSet
}

// NewWriter builds a write client. Empty base URLs mean the public endpoints.
func NewWriter(hc *http.Client, ts TokenSource, kmsBase, storageBase string) *Writer {
	return &Writer{httpBase: newBase(hc, ts, kmsBase, storageBase), limiters: KMSWriteLimiters}
}

// IsWriteClient marks the type for the tree-walk test.
func (*Writer) IsWriteClient() {}

// ReadKeyForWrite reads a key with the write credential for the executor's
// own precondition check.
func (w *Writer) ReadKeyForWrite(ctx context.Context, name string) (CryptoKey, error) {
	return w.getKey(ctx, name)
}

// PatchKeyRotation sets the key's rotation period and next rotation time. An
// empty period clears both (the update mask names them, the body sets none).
// It takes a token from the per-project, per-Region write limiter first.
func (w *Writer) PatchKeyRotation(ctx context.Context, name, period, next string) error {
	if !keyNameRE.MatchString(name) {
		return ErrBadName
	}
	if err := w.limiters.forKey(name).Wait(ctx); err != nil {
		return err
	}
	body := map[string]string{}
	if period != "" {
		body["rotationPeriod"], body["nextRotationTime"] = period, next
	}
	q := url.Values{"updateMask": {"rotationPeriod,nextRotationTime"}}
	return w.do(ctx, http.MethodPatch, w.kms+"/v1/"+name+"?"+q.Encode(), body, nil)
}

// ReadBucketForWrite reads a bucket with the write credential, for the
// executor's own precondition check.
func (w *Writer) ReadBucketForWrite(ctx context.Context, name string) (Bucket, error) {
	return w.getBucket(ctx, name)
}

// PatchBucketDefaultKey sets the bucket's default key, only if the bucket's
// metageneration still equals ifMetagen. An empty key removes the default.
func (w *Writer) PatchBucketDefaultKey(ctx context.Context, bucket, key string, ifMetagen int64) error {
	if !bucketNameRE.MatchString(bucket) || (key != "" && !keyNameRE.MatchString(key)) {
		return ErrBadName
	}
	var enc any // nil encodes as null: remove the default key
	if key != "" {
		enc = map[string]string{"defaultKmsKeyName": key}
	}
	q := url.Values{"ifMetagenerationMatch": {fmt.Sprint(ifMetagen)}, "fields": {"metageneration"}}
	return w.do(ctx, http.MethodPatch, w.store+"/storage/v1/b/"+url.PathEscape(bucket)+"?"+q.Encode(), map[string]any{"encryption": enc}, nil)
}

// ReadClient is the read-credential client.
type ReadClient struct{ httpBase }

// NewReadClient builds a read client. Empty base URLs mean the public endpoints.
func NewReadClient(hc *http.Client, ts TokenSource, kmsBase, storageBase string) *ReadClient {
	return &ReadClient{newBase(hc, ts, kmsBase, storageBase)}
}

// CryptoKeyOf reads a Cloud KMS key.
func (r *ReadClient) CryptoKeyOf(ctx context.Context, name string) (CryptoKey, error) {
	return r.getKey(ctx, name)
}

// BucketOf reads a bucket.
func (r *ReadClient) BucketOf(ctx context.Context, name string) (Bucket, error) {
	return r.getBucket(ctx, name)
}

const (
	roleEncrypterDecrypter = "roles/cloudkms.cryptoKeyEncrypterDecrypter"
	serviceAgentDomain     = "gs-project-accounts.iam.gserviceaccount.com"
)

// ServiceAgentMayUseKey reports whether the key's own IAM policy grants the
// bucket project's Cloud Storage service agent the encrypter/decrypter role.
// Bindings inherited from the key ring, project or organization are not read.
func (r *ReadClient) ServiceAgentMayUseKey(ctx context.Context, keyName, projectNumber string) (bool, error) {
	if !keyNameRE.MatchString(keyName) || projectNumber == "" || strings.ContainsAny(projectNumber, "/ @") {
		return false, ErrBadName
	}
	var pol struct {
		Bindings []struct {
			Role    string   `json:"role"`
			Members []string `json:"members"`
		} `json:"bindings"`
	}
	if err := r.do(ctx, http.MethodPost, r.kms+"/v1/"+keyName+":getIamPolicy", struct{}{}, &pol); err != nil {
		return false, err
	}
	want := "serviceAccount:service-" + projectNumber + "@" + serviceAgentDomain
	for _, b := range pol.Bindings {
		if b.Role != roleEncrypterDecrypter {
			continue
		}
		for _, m := range b.Members {
			if m == want {
				return true, nil
			}
		}
	}
	return false, nil
}
