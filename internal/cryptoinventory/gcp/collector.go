// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package gcp inventories the Cloud KMS keys of a Google Cloud project and the
// data-at-rest settings of the resources they protect (W41-06). It sends GET
// requests that list or describe metadata and nothing else: there is no code
// path to decrypt, sign, read a public key or touch a key version, and none to
// read an object or a table row.
package gcp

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

const (
	defaultServiceTimeout = 2 * time.Minute
	requestTimeout        = 30 * time.Second
	// maxPages stops a provider that keeps handing out the same page.
	maxPages = 1000
	// maxBody bounds one response; a project with thousands of disks stays under it.
	maxBody = 16 << 20
)

// Public Google API hosts. A test points Options at a fixture instead.
const (
	DefaultKMSBase      = "https://cloudkms.googleapis.com"
	DefaultStorageBase  = "https://storage.googleapis.com"
	DefaultComputeBase  = "https://compute.googleapis.com"
	DefaultBigQueryBase = "https://bigquery.googleapis.com"
	DefaultSQLBase      = "https://sqladmin.googleapis.com"
	DefaultCRMBase      = "https://cloudresourcemanager.googleapis.com"
	DefaultSecretBase   = "https://secretmanager.googleapis.com"
	DefaultGKEBase      = "https://container.googleapis.com"
	DefaultTokenURL     = "https://oauth2.googleapis.com/token"
)

// Options are the seams a deployment or a test may set. Empty means the public
// Google endpoint. The bearer token is sent to these bases and nowhere else.
type Options struct {
	KMSBase, StorageBase, ComputeBase, BigQueryBase, SQLBase, CRMBase string
	// SecretManagerBase and GKEBase serve the opt-in secretmanager and gke services.
	SecretManagerBase, GKEBase string
	// TokenURL replaces the token endpoint named in a service account key.
	TokenURL string
	// HTTPClient replaces the egress-guarded client; tests inject a plain one.
	HTTPClient *http.Client
}

// Collector implements inv.Collector for Google Cloud.
type Collector struct {
	Options Options
	// ServiceTimeout bounds one service; 0 means two minutes.
	ServiceTimeout time.Duration
	// Now is a test seam.
	Now func() time.Time
}

// New returns a collector that talks to Google Cloud.
func New() *Collector { return &Collector{} }

func (c *Collector) Provider() string { return inv.ProviderGCP }

func (o Options) withDefaults() Options {
	fill := func(v *string, def string) {
		if *v == "" {
			*v = def
		}
		*v = strings.TrimRight(*v, "/")
	}
	fill(&o.KMSBase, DefaultKMSBase)
	fill(&o.StorageBase, DefaultStorageBase)
	fill(&o.ComputeBase, DefaultComputeBase)
	fill(&o.BigQueryBase, DefaultBigQueryBase)
	fill(&o.SQLBase, DefaultSQLBase)
	fill(&o.CRMBase, DefaultCRMBase)
	fill(&o.SecretManagerBase, DefaultSecretBase)
	fill(&o.GKEBase, DefaultGKEBase)
	return o
}

var (
	projectRe  = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	locationRe = regexp.MustCompile(`^[a-z0-9-]{2,40}$`)
	keyRingRe  = regexp.MustCompile(`^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/[a-z0-9-]{2,40}/keyRings/[A-Za-z0-9_-]{1,63}$`)
	pathNameRe = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
)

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

// session is one run's authenticated view of the APIs.
type session struct {
	http  *http.Client
	token string
	opts  Options
}

func classed(class string, format string, args ...any) error {
	return &inv.ClassedError{Class: class, Err: fmt.Errorf(format, args...)}
}

// open builds the HTTP client, gets a token and proves it works for the
// project, returning the project the credentials act in.
func (c *Collector) open(ctx context.Context, src inv.Source, creds inv.Credentials) (*session, string, error) {
	opts := c.Options.withDefaults()
	client := opts.HTTPClient
	if client == nil {
		// Loopback is reachable only for the operator's own stand-in endpoint
		// of the from-environment source; a tenant's source never gets it.
		loop := src.Scope.FromEnvironment && isLoopbackURL(opts.KMSBase)
		client = egress.NewClient(egress.PolicyFromEnv(egress.Policy{
			AllowPrivate: true, AllowLoopback: loop, RequireHTTPS: !loop, Timeout: requestTimeout,
		}))
	}
	s := &session{http: client, opts: opts}

	if src.Scope.FromEnvironment {
		project := projectOfRing(firstOf(src.Scope.KeyRings))
		if project == "" {
			return nil, "", classed(inv.ClassInvalidSource, "the key ring is not a projects/{p}/locations/{l}/keyRings/{r} name")
		}
		if creds.Token == "" {
			return nil, "", classed(inv.ClassCredential, "no access token")
		}
		s.token = creds.Token
		return s, project, nil
	}

	project := src.Scope.ProjectID
	if !projectRe.MatchString(project) {
		return nil, "", classed(inv.ClassInvalidSource, "scope.project_id is not a project id")
	}
	switch {
	case creds.Token != "":
		s.token = creds.Token
	case creds.ServiceAccountJSON != "":
		tok, err := s.mintToken(ctx, creds.ServiceAccountJSON, c.now())
		if err != nil {
			return nil, "", err
		}
		s.token = tok
	default:
		return nil, "", classed(inv.ClassCredential, "credential holds no token or service_account_json")
	}

	// A cheap authorised read: the token is useless if it cannot see the project.
	var got struct {
		ProjectID string `json:"projectId"`
	}
	if err := s.get(ctx, opts.CRMBase, "/v3/projects/"+project, nil, &got); err != nil {
		return nil, "", &inv.ClassedError{Class: classify(err, inv.ClassIdentity), Err: err}
	}
	if got.ProjectID != "" && got.ProjectID != project {
		return nil, "", classed(inv.ClassIdentityMismatch, "credentials answered for a different project")
	}
	return s, project, nil
}

func firstOf(l []string) string {
	if len(l) == 0 {
		return ""
	}
	return l[0]
}

func projectOfRing(ring string) string {
	if !keyRingRe.MatchString(ring) {
		return ""
	}
	return strings.Split(ring, "/")[1]
}

func (c *Collector) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Identity is the project the credentials act in.
func (c *Collector) Identity(ctx context.Context, src inv.Source, creds inv.Credentials) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, requestTimeout*3)
	defer cancel()
	_, project, err := c.open(ctx, src, creds)
	return project, err
}

// httpError is a non-200 answer. It carries the status and the request path
// only: a response body can echo a credential.
type httpError struct {
	Status int
	Path   string
}

func (e *httpError) Error() string { return fmt.Sprintf("HTTP %d for GET %s", e.Status, e.Path) }

var (
	errBadJSON      = errors.New("response is not the expected JSON")
	errTooLarge     = errors.New("response is larger than the collector reads")
	errTooManyPages = errors.New("more pages than the collector reads")
)

// get sends one GET to a configured base. The path is built from validated
// names; no URL from a response is ever requested.
func (s *session) get(ctx context.Context, base, path string, q url.Values, out any) error {
	target := base + path
	if len(q) > 0 {
		target += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+s.token)
	req.Header.Set("Accept", "application/json")
	resp, err := s.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return &httpError{Status: resp.StatusCode, Path: path}
	}
	if len(body) > maxBody {
		return errTooLarge
	}
	// encoding/json errors can echo input fragments; say only what failed.
	if err := json.Unmarshal(body, out); err != nil {
		return errBadJSON
	}
	return nil
}

// list reads every page of a pageToken-driven listing.
func list[T any](ctx context.Context, s *session, base, path string, q url.Values, next func(*T) string, each func(*T)) error {
	var token string
	for range maxPages {
		qq := url.Values{}
		for k, v := range q {
			qq[k] = v
		}
		if token != "" {
			qq.Set("pageToken", token)
		}
		var page T
		if err := s.get(ctx, base, path, qq, &page); err != nil {
			return err
		}
		each(&page)
		n := next(&page)
		if n == "" || n == token {
			return nil
		}
		token = n
	}
	return errTooManyPages
}

func denied(err error) bool {
	var h *httpError
	return errors.As(err, &h) && (h.Status == http.StatusUnauthorized || h.Status == http.StatusForbidden)
}

func classify(err error, fallback string) string {
	var netErr net.Error
	switch {
	case denied(err):
		return inv.ClassAccessDenied
	case errors.Is(err, context.DeadlineExceeded):
		return inv.ClassTimeout
	case errors.Is(err, egress.ErrBlockedDestination):
		return inv.ClassUnreachable
	case errors.As(err, &netErr):
		if netErr.Timeout() {
			return inv.ClassTimeout
		}
		return inv.ClassUnreachable
	default:
		return fallback
	}
}

// run accumulates one refresh.
type run struct {
	project string
	result  inv.Result
	seen    map[string]bool // kind + native id
	// custody maps a crypto key name to its custody, for the resources it protects.
	custody map[string]string
}

func (r *run) add(a inv.Asset) {
	key := a.Kind + "\x00" + a.NativeID
	if r.seen[key] {
		return
	}
	r.seen[key] = true
	if a.Account == "" {
		a.Account = r.project
	}
	a.Region = strings.ToLower(a.Region)
	r.result.Assets = append(r.result.Assets, a)
}

func (r *run) fail(service, region string, err error) {
	r.result.ServiceErrors = append(r.result.ServiceErrors, inv.ServiceError{
		Service: service, Region: region, Class: classify(err, inv.ClassInternal), Detail: err.Error(),
	})
}

// Collect reads every wanted service. A service that fails is reported and the
// others carry on.
func (c *Collector) Collect(ctx context.Context, src inv.Source, creds inv.Credentials) (inv.Result, error) {
	openCtx, cancel := context.WithTimeout(ctx, requestTimeout*3)
	s, project, err := c.open(openCtx, src, creds)
	cancel()
	if err != nil {
		return inv.Result{}, err
	}
	timeout := c.ServiceTimeout
	if timeout <= 0 {
		timeout = defaultServiceTimeout
	}
	now := c.now()
	r := &run{project: project, seen: map[string]bool{}, custody: map[string]string{}}

	steps := []struct {
		service string
		read    func(context.Context) error
	}{
		// Keys come first: every other service resolves its references.
		{"kms", func(ctx context.Context) error { return r.keys(ctx, s, src.Scope.KeyRings, now) }},
		{"storage", func(ctx context.Context) error { return r.buckets(ctx, s) }},
		{"disks", func(ctx context.Context) error { return r.disks(ctx, s) }},
		{"bigquery", func(ctx context.Context) error { return r.datasets(ctx, s) }},
		{"sql", func(ctx context.Context) error { return r.sqlInstances(ctx, s) }},
		// Opt-in services: see ServiceSecretManager.
		{ServiceSecretManager, func(ctx context.Context) error { return r.secretManager(ctx, s) }},
		{ServiceGKE, func(ctx context.Context) error { return r.gkeClusters(ctx, s) }},
	}
	for _, step := range steps {
		optIn := step.service == ServiceSecretManager || step.service == ServiceGKE
		if optIn && !slices.Contains(src.Scope.Services, step.service) || !src.Scope.Wants(step.service) {
			continue
		}
		// The from-environment source is a key ring and a token: no project-wide reads.
		if src.Scope.FromEnvironment && step.service != "kms" {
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
