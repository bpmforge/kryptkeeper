// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package azure inventories the keys of an Azure subscription and the
// data-at-rest settings of the resources they protect (W41-05). Every request
// is a GET against Key Vault or Azure Resource Manager (plus the OAuth token
// call when a client secret is configured): nothing here can read a secret
// value, call a key operation or read a blob, and no response body that holds
// key material is ever decoded into a field.
//
// The JSON shapes follow the published Azure REST API reference. They have not
// been proven against a live subscription.
package azure

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	inv "kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/egress"
)

// Subtypes of the assets this collector reports.
const (
	SubtypeKey            = "azure-keyvault-key"
	SubtypeStorageAccount = "azure-storage-account"
	SubtypeDisk           = "azure-managed-disk"
	SubtypeSQLServer      = "azure-sql-server"
)

const (
	defaultARMBase        = "https://management.azure.com"
	defaultLoginBase      = "https://login.microsoftonline.com"
	defaultServiceTimeout = 2 * time.Minute
	requestTimeout        = 30 * time.Second
	// maxPages stops a provider that keeps handing out the same page.
	maxPages = 1000
	maxBody  = 8 << 20

	vaultScope = "https://vault.azure.net/.default"
	armScope   = "https://management.azure.com/.default"
)

var (
	errTooManyPages = errors.New("more pages than the collector reads")
	// errForeignHost is the refusal to send a bearer token anywhere but the
	// host it was issued for, even when a response asks for it.
	errForeignHost = errors.New("refused: the address is not on the host this request was authorised for")

	tenantRe = regexp.MustCompile(`^[0-9A-Za-z.-]{1,128}$`)
	// The vault token goes to whatever vault host a discovered vault names, so
	// that host must be a Key Vault. Mirrors the source validation.
	vaultHostRe = regexp.MustCompile(`^[a-zA-Z0-9-]{3,127}\.(vault\.azure\.net|managedhsm\.azure\.net|vault\.usgovcloudapi\.net|vault\.azure\.cn)$`)
)

// Options are test seams; the zero value talks to public Azure.
type Options struct {
	ARMBase   string
	LoginBase string
	// HTTPClient replaces the egress-guarded client.
	HTTPClient *http.Client
	// AnyVaultHost lifts the "vault hosts only" check so a fixture server can
	// play a vault.
	AnyVaultHost bool
}

// Collector implements inv.Collector for Azure.
type Collector struct {
	// ServiceTimeout bounds one service; 0 means two minutes.
	ServiceTimeout time.Duration
	// Now is a test seam.
	Now  func() time.Time
	opts Options
}

// New returns a collector that talks to Azure.
func New() *Collector { return &Collector{} }

// NewWithOptions returns a collector with its endpoints replaced.
func NewWithOptions(o Options) *Collector { return &Collector{opts: o} }

func (c *Collector) Provider() string { return inv.ProviderAzure }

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
	case errors.Is(err, context.DeadlineExceeded):
		return inv.ClassTimeout
	case errors.Is(err, egress.ErrBlockedDestination), errors.Is(err, errForeignHost):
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

func isLoopbackURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if strings.EqualFold(u.Hostname(), "localhost") {
		return true
	}
	ip := net.ParseIP(u.Hostname())
	return ip != nil && ip.IsLoopback()
}

// guardedClient guards every call. Loopback and plain http are reachable only
// for the operator's own vault of the from-environment source.
func guardedClient(src inv.Source) *http.Client {
	loopback := src.Scope.FromEnvironment && len(src.Scope.VaultURLs) == 1 && isLoopbackURL(src.Scope.VaultURLs[0])
	return egress.NewClient(egress.PolicyFromEnv(egress.Policy{
		AllowPrivate:  true,
		AllowLoopback: loopback,
		RequireHTTPS:  !loopback,
		Timeout:       requestTimeout,
	}))
}

// target is the one host a bearer token may be sent to.
type target struct{ scheme, host, token string }

// session is one Identity or Collect call: it holds the tokens it fetched so a
// run logs in once per audience.
type session struct {
	http      *http.Client
	armBase   *url.URL
	loginBase string
	creds     inv.Credentials
	anyVault  bool
	tokens    map[string]string
}

func (c *Collector) newSession(src inv.Source, creds inv.Credentials) (*session, error) {
	arm := c.opts.ARMBase
	if arm == "" {
		arm = defaultARMBase
	}
	base, err := url.Parse(strings.TrimRight(arm, "/"))
	if err != nil || base.Host == "" || base.User != nil {
		return nil, &inv.ClassedError{Class: inv.ClassInternal, Err: errors.New("invalid Azure Resource Manager address")}
	}
	login := c.opts.LoginBase
	if login == "" {
		login = defaultLoginBase
	}
	client := c.opts.HTTPClient
	if client == nil {
		client = guardedClient(src)
	}
	return &session{http: client, armBase: base, loginBase: strings.TrimRight(login, "/"), creds: creds,
		anyVault: c.opts.AnyVaultHost, tokens: map[string]string{}}, nil
}

func (s *session) hasLogin() bool {
	return s.creds.TenantID != "" && s.creds.ClientID != "" && s.creds.ClientSecret != ""
}

// token returns the static token or logs in with the client secret. The secret
// goes to the login endpoint only, and no error or detail carries it.
func (s *session) token(ctx context.Context, scope, static string) (string, error) {
	if static != "" {
		return static, nil
	}
	if !s.hasLogin() {
		return "", &inv.ClassedError{Class: inv.ClassCredential,
			Err: errors.New("the credential holds neither a token nor a tenant_id, client_id and client_secret")}
	}
	if t := s.tokens[scope]; t != "" {
		return t, nil
	}
	tok, err := MintToken(ctx, s.http, s.loginBase, s.creds, scope)
	if err != nil {
		return "", err
	}
	s.tokens[scope] = tok
	return tok, nil
}

// VaultScope is the audience of a Key Vault data-plane token.
const VaultScope = vaultScope

// MintToken is the OAuth client-credentials login: it exchanges the stored
// tenant_id, client_id and client_secret for a short-lived bearer token for
// scope. The secret goes to the login endpoint only, over hc (which the caller
// builds egress-guarded), and no error or detail carries it. An empty
// loginBase means public Azure.
func MintToken(ctx context.Context, hc *http.Client, loginBase string, creds inv.Credentials, scope string) (string, error) {
	if creds.TenantID == "" || creds.ClientID == "" || creds.ClientSecret == "" {
		return "", &inv.ClassedError{Class: inv.ClassCredential,
			Err: errors.New("the credential holds no tenant_id, client_id and client_secret")}
	}
	if loginBase == "" {
		loginBase = defaultLoginBase
	}
	loginBase = strings.TrimRight(loginBase, "/")
	if !tenantRe.MatchString(creds.TenantID) {
		return "", &inv.ClassedError{Class: inv.ClassCredential, Err: errors.New("tenant_id is not a tenant id or domain")}
	}
	form := url.Values{
		"grant_type": {"client_credentials"}, "client_id": {creds.ClientID},
		"client_secret": {creds.ClientSecret}, "scope": {scope},
	}
	endpoint := loginBase + "/" + creds.TenantID + "/oauth2/v2.0/token"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return "", &inv.ClassedError{Class: inv.ClassCredential, Err: errors.New("invalid login address")}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", &inv.ClassedError{Class: classify(err, inv.ClassCredential), Err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		// The body is not echoed: an error document may repeat the request.
		return "", &inv.ClassedError{Class: inv.ClassCredential, Err: fmt.Errorf("login refused: HTTP %d", resp.StatusCode)}
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	if json.Unmarshal(body, &out) != nil || out.AccessToken == "" {
		return "", &inv.ClassedError{Class: inv.ClassCredential, Err: errors.New("login answered without an access token")}
	}
	return out.AccessToken, nil
}

func (s *session) armTarget(ctx context.Context) (target, error) {
	tok, err := s.token(ctx, armScope, s.creds.ManagementToken)
	if err != nil {
		return target{}, err
	}
	return target{s.armBase.Scheme, s.armBase.Host, tok}, nil
}

// get fetches one JSON document. It refuses any address off the target's host
// before a byte, and so a token, is sent.
func (s *session) get(ctx context.Context, t target, raw string, out any) error {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Scheme != t.scheme || !strings.EqualFold(u.Host, t.host) {
		return errForeignHost
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return errForeignHost
	}
	req.Header.Set("Authorization", "Bearer "+t.token)
	req.Header.Set("Accept", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 400 {
		return &httpError{Status: resp.StatusCode, Path: u.Path}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("unreadable response from %s", u.Path)
	}
	return nil
}

// list follows nextLink until it ends.
func list[T any](ctx context.Context, s *session, t target, first string) ([]T, error) {
	var all []T
	seen := map[string]bool{}
	next := first
	for range maxPages {
		var page struct {
			Value    []T    `json:"value"`
			NextLink string `json:"nextLink"`
		}
		if err := s.get(ctx, t, next, &page); err != nil {
			return all, err
		}
		all = append(all, page.Value...)
		if page.NextLink == "" {
			return all, nil
		}
		if seen[page.NextLink] || page.NextLink == next {
			return all, errTooManyPages
		}
		seen[page.NextLink] = true
		next = page.NextLink
	}
	return all, errTooManyPages
}

// Identity is the subscription the credentials act in, or the vault host of a
// from-environment source (which has no subscription and no ARM access).
func (c *Collector) Identity(ctx context.Context, src inv.Source, creds inv.Credentials) (string, error) {
	if src.Scope.FromEnvironment {
		if len(src.Scope.VaultURLs) != 1 {
			return "", &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("a from-environment source names one vault")}
		}
		u, err := url.Parse(src.Scope.VaultURLs[0])
		if err != nil || u.Host == "" {
			return "", &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("invalid vault address")}
		}
		return strings.ToLower(u.Host), nil
	}
	sub := src.Scope.SubscriptionID
	if sub == "" {
		return "", &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("no subscription")}
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout*2)
	defer cancel()
	s, err := c.newSession(src, creds)
	if err != nil {
		return "", err
	}
	t, err := s.armTarget(ctx)
	if err != nil {
		return "", err
	}
	var out struct {
		SubscriptionID string `json:"subscriptionId"`
	}
	if err := s.get(ctx, t, s.armURL("/subscriptions/"+url.PathEscape(sub), "2022-12-01"), &out); err != nil {
		return "", &inv.ClassedError{Class: classify(err, inv.ClassIdentity), Err: err}
	}
	if out.SubscriptionID == "" {
		return "", &inv.ClassedError{Class: inv.ClassIdentity, Err: errors.New("Azure reported no subscription id")}
	}
	return out.SubscriptionID, nil
}

func (s *session) armURL(path, apiVersion string) string {
	return s.armBase.Scheme + "://" + s.armBase.Host + strings.TrimRight(s.armBase.Path, "/") + path + "?api-version=" + apiVersion
}

// run accumulates one refresh.
type run struct {
	s       *session
	src     inv.Source
	account string
	sub     string
	result  inv.Result
	seen    map[string]bool // kind + native id
	// keys maps a listed key's id to its custody, for the resources it protects.
	keys map[string]string
	// purge holds what ARM said about each discovered vault.
	purge map[string]bool
	arm   *target
	now   func() time.Time
}

func (r *run) add(a inv.Asset) {
	key := a.Kind + "\x00" + a.NativeID
	if r.seen[key] {
		return
	}
	r.seen[key] = true
	if a.Account == "" {
		a.Account = r.account
	}
	r.result.Assets = append(r.result.Assets, a)
}

func (r *run) fail(service, region string, err error) {
	r.result.ServiceErrors = append(r.result.ServiceErrors, inv.ServiceError{
		Service: service, Region: region, Class: classify(err, inv.ClassInternal), Detail: err.Error(),
	})
}

func (r *run) armT(ctx context.Context) (target, error) {
	if r.arm != nil {
		return *r.arm, nil
	}
	t, err := r.s.armTarget(ctx)
	if err != nil {
		return target{}, err
	}
	r.arm = &t
	return t, nil
}

// Collect reads every wanted service. A service that fails is reported and the
// others carry on.
func (c *Collector) Collect(ctx context.Context, src inv.Source, creds inv.Credentials) (inv.Result, error) {
	env := src.Scope.FromEnvironment
	s, err := c.newSession(src, creds)
	if err != nil {
		return inv.Result{}, err
	}
	r := &run{s: s, src: src, sub: src.Scope.SubscriptionID, seen: map[string]bool{}, keys: map[string]string{}, purge: map[string]bool{}, now: time.Now}
	if c.Now != nil {
		r.now = c.Now
	}
	if env {
		id, err := c.Identity(ctx, src, creds)
		if err != nil {
			return inv.Result{}, err
		}
		r.account = id
	} else {
		if r.sub == "" {
			return inv.Result{}, &inv.ClassedError{Class: inv.ClassInvalidSource, Err: errors.New("no subscription")}
		}
		r.account = r.sub
	}
	// A missing credential is a failed run, not a partial one.
	if env && creds.Token == "" && !s.hasLogin() || !env && creds.ManagementToken == "" && !s.hasLogin() {
		return inv.Result{}, &inv.ClassedError{Class: inv.ClassCredential, Err: errors.New("the credential holds no usable token")}
	}
	timeout := c.ServiceTimeout
	if timeout <= 0 {
		timeout = defaultServiceTimeout
	}
	steps := []struct {
		service string
		read    func(context.Context) error
	}{
		// Keys come first: the resources resolve their key references.
		{"keyvault", r.keyvault},
		{"storage", r.storage},
		{"disks", r.disks},
		{"sql", r.sqlServers},
		// Opt-in services: see ServiceKeyVaultSecrets.
		{ServiceKeyVaultSecrets, r.keyvaultSecrets},
		{ServiceAKS, r.aksClusters},
	}
	for _, step := range steps {
		optIn := step.service == ServiceKeyVaultSecrets || step.service == ServiceAKS
		if optIn && !slices.Contains(src.Scope.Services, step.service) || !src.Scope.Wants(step.service) ||
			env && step.service != "keyvault" && step.service != ServiceKeyVaultSecrets {
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, timeout)
		if err := step.read(sctx); err != nil {
			r.fail(step.service, "", err)
		}
		cancel()
	}
	return r.result, nil
}
