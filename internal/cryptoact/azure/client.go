// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package azure holds the Azure Key Vault action executors of 2.0 (W46-07,
// D-380, D-383): crypto.key.enable_rotation. crypto.key.rotate_now is not
// built (no undo). Every type here ships Preview until a run on a real
// account (D-380); the recorded-response tests are the only proof so far.
//
// The write client and the read client are different types with different
// credentials. Errors carry short fixed text and never a provider body, a
// URL or a token.
package azure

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
	"time"

	"kryptkeeper/internal/cryptoact"
)

// Preview is true: Azure actions need an account run before the label goes.
const Preview = true

// APIVersion is the Key Vault data-plane version read on 2026-12-03 (W46-01).
const APIVersion = "2025-07-01"

// Errors. None echoes a provider message.
var (
	ErrAccessDenied      = errors.New("azure keyvault: access denied")
	ErrCredentialRevoked = errors.New("azure keyvault: credential rejected or revoked")
	ErrThrottled         = errors.New("azure keyvault: throttled")
	ErrNotFound          = errors.New("azure keyvault: key not found")
	ErrProvider          = errors.New("azure keyvault: provider error")
	ErrBadKeyID          = errors.New("azure keyvault: key id is not a vault key url")
)

// LifetimeAction is one entry of a rotation policy. Type is Rotate or Notify;
// exactly one of the two triggers is set.
type LifetimeAction struct {
	Type             string
	TimeAfterCreate  string // ISO 8601 duration, Rotate
	TimeBeforeExpiry string // ISO 8601 duration, Notify
}

// RotationPolicy is a key's rotation policy as the service reports it.
type RotationPolicy struct {
	Actions    []LifetimeAction
	ExpiryTime string // ISO 8601 duration applied to new versions; empty when unset
}

// WriteClient is what an executor may do with the write credential. The
// reads are the executor's own pre-state and precondition read.
type WriteClient interface {
	cryptoact.WriteClient
	CurrentRotationPolicy(ctx context.Context, keyID string) (RotationPolicy, error)
	ReplaceRotationPolicy(ctx context.Context, keyID string, p RotationPolicy) error
}

// Reader is the read credential's view, used by Plan and Verify.
type Reader interface {
	RotationPolicyOf(ctx context.Context, keyID string) (RotationPolicy, error)
	KeyCreatedAt(ctx context.Context, keyID string) (time.Time, error)
}

// TokenSource returns a bearer token for the vault resource. The token is
// fetched per call and never stored by this package.
type TokenSource func(ctx context.Context) (string, error)

type httpBase struct {
	hc        *http.Client
	token     TokenSource
	allowHost func(host string) bool
	allowHTTP bool
}

var vaultSuffixes = []string{".vault.azure.net", ".vault.azure.cn", ".vault.usgovcloudapi.net", ".vault.microsoftazure.de"}

func defaultAllowHost(host string) bool {
	h := strings.ToLower(host)
	for _, s := range vaultSuffixes {
		if strings.HasSuffix(h, s) {
			return true
		}
	}
	return false
}

func newBase(hc *http.Client, ts TokenSource) httpBase {
	if hc == nil {
		hc = &http.Client{Timeout: 30 * time.Second}
	}
	return httpBase{hc: hc, token: ts, allowHost: defaultAllowHost}
}

// keyNameRE is Key Vault's own key-name alphabet; it keeps "..", "." and
// encoded separators out of the request path.
var keyNameRE = regexp.MustCompile(`^[0-9A-Za-z-]{1,127}$`)

// keyURL validates a key id of the form https://{vault}.vault.azure.net/keys/{name}.
// The bearer token is only ever sent to a vault host.
func (b httpBase) keyURL(keyID string) (*url.URL, error) {
	u, err := url.Parse(keyID)
	if err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, ErrBadKeyID
	}
	if u.Scheme != "https" && !(b.allowHTTP && u.Scheme == "http") {
		return nil, ErrBadKeyID
	}
	if !b.allowHost(u.Hostname()) {
		return nil, ErrBadKeyID
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) != 2 || parts[0] != "keys" || !keyNameRE.MatchString(parts[1]) || u.User != nil {
		return nil, ErrBadKeyID
	}
	return u, nil
}

func (b httpBase) do(ctx context.Context, method, keyID, suffix string, body any, out any) error {
	u, err := b.keyURL(keyID)
	if err != nil {
		return err
	}
	u.Path = strings.TrimRight(u.Path, "/") + suffix
	u.RawQuery = "api-version=" + APIVersion
	var rdr io.Reader
	if body != nil {
		buf, merr := json.Marshal(body)
		if merr != nil {
			return ErrProvider
		}
		rdr = bytes.NewReader(buf)
	}
	tok, err := b.token(ctx)
	if err != nil || tok == "" {
		return ErrCredentialRevoked
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rdr)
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

type policyWire struct {
	LifetimeActions []struct {
		Trigger struct {
			TimeAfterCreate  string `json:"timeAfterCreate,omitempty"`
			TimeBeforeExpiry string `json:"timeBeforeExpiry,omitempty"`
		} `json:"trigger"`
		Action struct {
			Type string `json:"type"`
		} `json:"action"`
	} `json:"lifetimeActions"`
	Attributes struct {
		ExpiryTime string `json:"expiryTime,omitempty"`
	} `json:"attributes"`
}

func (w policyWire) policy() RotationPolicy {
	p := RotationPolicy{ExpiryTime: w.Attributes.ExpiryTime}
	for _, a := range w.LifetimeActions {
		p.Actions = append(p.Actions, LifetimeAction{Type: a.Action.Type, TimeAfterCreate: a.Trigger.TimeAfterCreate, TimeBeforeExpiry: a.Trigger.TimeBeforeExpiry})
	}
	return p
}

func wireOf(p RotationPolicy) policyWire {
	var w policyWire
	w.LifetimeActions = make([]struct {
		Trigger struct {
			TimeAfterCreate  string `json:"timeAfterCreate,omitempty"`
			TimeBeforeExpiry string `json:"timeBeforeExpiry,omitempty"`
		} `json:"trigger"`
		Action struct {
			Type string `json:"type"`
		} `json:"action"`
	}, len(p.Actions))
	for i, a := range p.Actions {
		w.LifetimeActions[i].Trigger.TimeAfterCreate = a.TimeAfterCreate
		w.LifetimeActions[i].Trigger.TimeBeforeExpiry = a.TimeBeforeExpiry
		w.LifetimeActions[i].Action.Type = a.Type
	}
	w.Attributes.ExpiryTime = p.ExpiryTime
	return w
}

func (b httpBase) getPolicy(ctx context.Context, keyID string) (RotationPolicy, error) {
	var w policyWire
	err := b.do(ctx, http.MethodGet, keyID, "/rotationpolicy", nil, &w)
	if errors.Is(err, ErrNotFound) {
		// A key that never had a policy: what the service answers is not
		// confirmed (W46-01 section 10). Plan reads the key first, so a
		// missing key is caught there and 404 here means "no policy".
		return RotationPolicy{}, nil
	}
	if err != nil {
		return RotationPolicy{}, err
	}
	return w.policy(), nil
}

// Writer is the write-credential client. Its methods are called only from an
// Action (tree-walk test).
type Writer struct{ httpBase }

// NewWriter builds a write client over a token source.
func NewWriter(hc *http.Client, ts TokenSource) *Writer { return &Writer{newBase(hc, ts)} }

// IsWriteClient marks the type for the tree-walk test.
func (*Writer) IsWriteClient() {}

// CurrentRotationPolicy reads the policy with the write credential, for the
// executor's own precondition check.
func (w *Writer) CurrentRotationPolicy(ctx context.Context, keyID string) (RotationPolicy, error) {
	return w.getPolicy(ctx, keyID)
}

// ReplaceRotationPolicy sends the full desired policy.
func (w *Writer) ReplaceRotationPolicy(ctx context.Context, keyID string, p RotationPolicy) error {
	return w.do(ctx, http.MethodPut, keyID, "/rotationpolicy", wireOf(p), nil)
}

// ReadClient is the read-credential client.
type ReadClient struct{ httpBase }

// NewReadClient builds a read client over a token source.
func NewReadClient(hc *http.Client, ts TokenSource) *ReadClient { return &ReadClient{newBase(hc, ts)} }

// RotationPolicyOf reads the rotation policy.
func (r *ReadClient) RotationPolicyOf(ctx context.Context, keyID string) (RotationPolicy, error) {
	return r.getPolicy(ctx, keyID)
}

// KeyCreatedAt reads the current key version's creation time. A missing key
// is ErrNotFound.
func (r *ReadClient) KeyCreatedAt(ctx context.Context, keyID string) (time.Time, error) {
	var k struct {
		Attributes struct {
			Created int64 `json:"created"`
		} `json:"attributes"`
	}
	if err := r.do(ctx, http.MethodGet, keyID, "", nil, &k); err != nil {
		return time.Time{}, err
	}
	if k.Attributes.Created <= 0 {
		return time.Time{}, ErrProvider
	}
	return time.Unix(k.Attributes.Created, 0).UTC(), nil
}
