// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package vault

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/egress"
)

const (
	requestTimeout = 30 * time.Second
	maxBody        = 8 << 20
	tokenHeader    = "X-Vault-Token"
)

type httpError struct {
	Status int
	Path   string
}

func (e *httpError) Error() string { return fmt.Sprintf("HTTP %d for %s", e.Status, e.Path) }

func status(err error) int {
	var he *httpError
	if errors.As(err, &he) {
		return he.Status
	}
	return 0
}

func classify(err error, fallback string) string {
	var ce *inv.ClassedError
	var ne net.Error
	switch s := status(err); {
	case errors.As(err, &ce):
		return ce.Class
	case s == http.StatusUnauthorized || s == http.StatusForbidden:
		return inv.ClassAccessDenied
	case s >= 300:
		return inv.ClassUnreachable
	case errors.Is(err, context.DeadlineExceeded):
		return inv.ClassTimeout
	case errors.Is(err, egress.ErrBlockedDestination):
		return inv.ClassUnreachable
	case errors.As(err, &ne):
		if ne.Timeout() {
			return inv.ClassTimeout
		}
		return inv.ClassUnreachable
	default:
		return fallback
	}
}

// guardedClient is the only HTTP client this package builds. Redirects are
// refused: a standby that redirects would otherwise take the token to a host
// the operator never named.
func guardedClient() *http.Client {
	return egress.NewClient(egress.PolicyFromEnv(egress.Policy{
		AllowPrivate: true,
		RequireHTTPS: true,
		Timeout:      requestTimeout,
	}))
}

// api sends requests to one Vault address. Every request passes through do,
// and do asks the allowlist first.
type api struct {
	http  *http.Client
	base  *url.URL
	token string
	allow allowlist
}

func newAPI(client *http.Client, endpoint string) (*api, error) {
	u, err := url.Parse(strings.TrimRight(endpoint, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.Path != "" {
		return nil, &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("invalid Vault address")}
	}
	if client == nil {
		client = guardedClient()
	}
	return &api{http: client, base: u}, nil
}

// do sends one request and decodes a JSON answer. The token goes in the header
// of requests that need one; seal-status is unauthenticated and the login call
// is how a token is obtained. Error values carry the status and path, never a
// response body: Vault error documents can repeat what was sent.
func (a *api) do(ctx context.Context, method, path string, body, out any) error {
	if err := a.allow.check(method, path); err != nil {
		return err
	}
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return errors.New("unencodable request")
		}
		rdr = bytes.NewReader(b)
	}
	u := *a.base
	u.Path = "/v1/" + path
	req, err := http.NewRequestWithContext(ctx, method, u.String(), rdr)
	if err != nil {
		return errors.New("invalid request")
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if a.token != "" && path != "sys/seal-status" && path != approleLogin {
		req.Header.Set(tokenHeader, a.token)
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		return &httpError{Status: resp.StatusCode, Path: path}
	}
	if out == nil {
		return nil
	}
	if json.Unmarshal(raw, out) != nil {
		return fmt.Errorf("unreadable response from %s", path)
	}
	return nil
}

// login sets the token: the credential's own, or one from AppRole (the role
// id in client_id, the secret id in client_secret). No token is revoked
// afterwards, since revoking is a write this package never makes; AppRole
// tokens expire by their TTL.
func (a *api) login(ctx context.Context, creds inv.Credentials) error {
	tok := strings.TrimSpace(creds.Token)
	if tok == "" {
		if creds.ClientID == "" || creds.ClientSecret == "" {
			return &inv.ClassedError{Class: inv.ClassCredential,
				Err: errors.New("the credential holds neither a token nor a client_id (role id) and client_secret (secret id)")}
		}
		var out struct {
			Auth struct {
				ClientToken string `json:"client_token"`
			} `json:"auth"`
		}
		err := a.do(ctx, methodPost, approleLogin, map[string]string{"role_id": creds.ClientID, "secret_id": creds.ClientSecret}, &out)
		if err != nil {
			if s := status(err); s == http.StatusBadRequest || s == http.StatusUnauthorized || s == http.StatusForbidden {
				return &inv.ClassedError{Class: inv.ClassCredential, Err: fmt.Errorf("AppRole login refused: HTTP %d", s)}
			}
			return &inv.ClassedError{Class: classify(err, inv.ClassCredential), Err: err}
		}
		if out.Auth.ClientToken == "" {
			return &inv.ClassedError{Class: inv.ClassCredential, Err: errors.New("AppRole login answered without a token")}
		}
		tok = out.Auth.ClientToken
	}
	if strings.ContainsFunc(tok, func(r rune) bool { return r < 0x21 || r > 0x7e }) {
		return &inv.ClassedError{Class: inv.ClassCredential, Err: errors.New("the token is not a header-safe string")}
	}
	a.token = tok
	return nil
}
