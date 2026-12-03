// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"kryptkeeper/internal/codeinventory"
	"kryptkeeper/internal/cryptoinventory"
	"kryptkeeper/internal/gitprovider"
	"kryptkeeper/internal/logging"
)

// W45-06 (D-373): Git connections and scheduled scan jobs. The token is
// write-only: it arrives in a request, goes straight into the outbound
// credential store and only the credential's id is kept. Nothing below puts a
// token, a provider URL or a provider message into a response, an audit row
// or a log line.

const (
	// ScheduledScanKeyID is the api_key_id the scheduler's ingest must stamp
	// on a scan it stores, so "last_upload" can tell a pipeline upload from a
	// scheduled scan. An upload by a key (or the bootstrap token) never
	// carries it.
	ScheduledScanKeyID = codeinventory.ScheduledScanKeyID

	// WarnTokenCanWrite is the warning a connection test raises for a token
	// that can modify repositories (D-373): accepted, with advice.
	WarnTokenCanWrite = "code.connection_token_can_write"

	// WarnTokenScopeUnverified is the softer note for a provider that cannot
	// report what a token may do (Gitea, a fine-grained GitHub token): the
	// hub does not claim the token can write, only that it could not check.
	WarnTokenScopeUnverified = "code.connection_token_scope_unverified"

	codeConnectionBodyMax = 64 << 10
	codeTokenMax          = 4096
	codeTestTimeout       = 30 * time.Second
	codeJobsDefaultWindow = 90 * 24 * time.Hour

	// codeCredentialPrefix marks credentials this API created, so deleting or
	// replacing a connection removes only what it made, never a credential an
	// operator bound by reference.
	codeCredentialPrefix = "gitconn-"
)

var errCredentialSeal = errors.New("the credential store refused the token")

var errCodeCredential = errors.New("credential_ref does not name an api_token credential of this tenant")

// ScanEnqueuer queues "scan now" jobs. *codeinventory.Scheduler satisfies it.
// With the feature off it returns codeinventory.ErrSchedulerDisabled; a nil
// ScanEnqueuer reads as not supported.
type ScanEnqueuer interface {
	EnqueueNow(ctx context.Context, tenant, connectionID, repo string) ([]codeinventory.Job, error)
}

// codeScanOptions are the collaborators of the connection routes that the
// crypto inventory service does not hold. The zero value is valid: the
// feature then reads its flag from the environment, builds provider clients
// itself and cannot enqueue.
type codeScanOptions struct {
	Config    ConfigStore
	Enqueuer  ScanEnqueuer
	NewClient func(gitprovider.Config) (gitprovider.Client, error) // tests inject a fake
}

// codeConnections serves /api/v1/code/connections and /api/v1/code/jobs.
type codeConnections struct {
	*codeHandlers
	opts codeScanOptions

	once  sync.Once
	conns *codeinventory.ConnectionStore
	jobs  *codeinventory.JobStore
	err   error
}

func (c *codeConnections) stores() (*codeinventory.ConnectionStore, *codeinventory.JobStore, error) {
	c.once.Do(func() {
		db, postgres := c.svc.Store.Handle()
		conns, jobs := codeinventory.NewConnectionStore(db, postgres), codeinventory.NewJobStore(db, postgres)
		if c.err = conns.EnsureSchema(context.Background()); c.err != nil {
			return
		}
		if c.err = jobs.EnsureSchema(context.Background()); c.err != nil {
			return
		}
		c.conns, c.jobs = conns, jobs
	})
	return c.conns, c.jobs, c.err
}

func (c *codeConnections) register(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/code/connections", func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet:
			c.list(w, r)
		case http.MethodPost:
			c.create(w, r)
		default:
			writeMethodNotAllowed(w, http.MethodGet+", "+http.MethodPost)
		}
	})
	mux.HandleFunc("/api/v1/code/connections/", func(w http.ResponseWriter, r *http.Request) {
		id, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/api/v1/code/connections/"), "/")
		switch {
		case id == "" || strings.Contains(rest, "/") || (rest != "" && rest != "test" && rest != "scan"):
			writeNotFound(w, "code connection not found")
		case rest == "test" || rest == "scan":
			if r.Method != http.MethodPost {
				writeMethodNotAllowed(w, http.MethodPost)
				return
			}
			if rest == "test" {
				c.test(w, r, id)
			} else {
				c.scan(w, r, id)
			}
		default:
			switch r.Method {
			case http.MethodGet:
				c.get(w, r, id)
			case http.MethodPatch:
				c.update(w, r, id)
			case http.MethodDelete:
				c.remove(w, r, id)
			default:
				writeMethodNotAllowed(w, http.MethodGet+", "+http.MethodPatch+", "+http.MethodDelete)
			}
		}
	})
	mux.HandleFunc("/api/v1/code/jobs", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeMethodNotAllowed(w, http.MethodGet)
			return
		}
		c.listJobs(w, r)
	})
}

const resConnection = "code_connection"

// gate authenticates, authorizes (key.manage to write; key.manage or
// report.read to read), then checks the feature flag. The order matters: a
// caller without the permission learns nothing about the flag, and every
// refusal leaves an audit row. A code-scan:upload key holds neither
// permission, so it opens nothing here.
func (c *codeConnections) gate(w http.ResponseWriter, r *http.Request, action, id string, write bool) (AuthPrincipal, *codeinventory.ConnectionStore, *codeinventory.JobStore, bool) {
	pd, err := c.auth.AuthenticatePrincipalDetails(r, time.Now())
	if err != nil {
		emitAuditEvent(r, c.audit, "", action, resConnection, id, AuditOutcomeDenied)
		writeUnauthorized(w)
		return pd, nil, nil, false
	}
	perms, admin := principalPermissions(pd, c.roles)
	allowed, need := admin || perms["key.manage"] || perms["report.read"], "key.manage or report.read"
	if write {
		allowed, need = admin || perms["key.manage"], "key.manage"
	}
	if !allowed {
		emitAuditEvent(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeDenied)
		writeForbidden(w, need+" permission required")
		return pd, nil, nil, false
	}
	if c.svc == nil {
		emitAuditEvent(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeFailure)
		writeServiceUnavailable(w, "code inventory unavailable")
		return pd, nil, nil, false
	}
	on, err := CodeScanScheduledEnabled(r.Context(), c.opts.Config)
	if err != nil {
		c.unavailable(w, r, pd, action, id, err)
		return pd, nil, nil, false
	}
	if !on {
		c.notSupported(w, r, pd, action, id, "scheduled code scans are off; set "+configKeyCodeScanEnabled)
		return pd, nil, nil, false
	}
	conns, jobs, err := c.stores()
	if err != nil {
		c.unavailable(w, r, pd, action, id, err)
		return pd, nil, nil, false
	}
	return pd, conns, jobs, true
}

// notSupported answers 501 with the not_supported code: the feature is off,
// which is neither an error of the caller nor an outage.
func (c *codeConnections) notSupported(w http.ResponseWriter, r *http.Request, pd AuthPrincipal, action, id, msg string) {
	emitAuditEventDetail(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeFailure, `{"error":"not_supported"}`)
	writeErrorEnvelope(w, http.StatusNotImplemented, "not_supported", msg)
}

func (c *codeConnections) unavailable(w http.ResponseWriter, r *http.Request, pd AuthPrincipal, action, id string, err error) {
	logging.Warnf("code connections %s: %v", action, err) // store and provider errors carry no token (see gitprovider.wrap)
	emitAuditEvent(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeFailure)
	writeServiceUnavailable(w, "code connections unavailable")
}

// ---- views ----

type codeRepoLinkView struct {
	Repository     string `json:"repository"`
	SourceID       string `json:"source_id,omitempty"`
	DefaultBranch  string `json:"default_branch,omitempty"`
	NotVisible     bool   `json:"not_visible"`
	LastCommit     string `json:"last_scheduled_commit,omitempty"`
	LastScheduled  string `json:"last_scheduled_at,omitempty"`
	ConsecMisses   int    `json:"consecutive_misses"`
	ScannerVersion string `json:"scanner_version,omitempty"`
	RulesetVersion string `json:"ruleset_version,omitempty"`
}

type codeConnectionView struct {
	ID                    string             `json:"id"`
	Name                  string             `json:"name"`
	Provider              string             `json:"provider"`
	BaseURL               string             `json:"base_url,omitempty"`
	CredentialRef         string             `json:"credential_ref,omitempty"`
	Owners                []string           `json:"owners"`
	Include               []string           `json:"include"`
	Exclude               []string           `json:"exclude"`
	IncludeArchived       bool               `json:"include_archived"`
	IncludeForks          bool               `json:"include_forks"`
	MaxRepos              int                `json:"max_repos"`
	Schedule              string             `json:"schedule"`
	ScheduleHour          int                `json:"schedule_hour"`
	MaxArchiveMB          int                `json:"max_archive_mb"`
	Enabled               bool               `json:"enabled"`
	LastListingStatus     string             `json:"last_listing_status,omitempty"`
	LastListingAt         string             `json:"last_listing_at,omitempty"`
	LastListingErrorClass string             `json:"last_listing_error_class,omitempty"`
	RepositoryCount       int                `json:"repository_count"`
	NotVisibleCount       int                `json:"not_visible_count"`
	Repositories          []codeRepoLinkView `json:"repositories,omitempty"`
	CreatedAt             string             `json:"created_at"`
	UpdatedAt             string             `json:"updated_at"`
}

func (c *codeConnections) view(ctx context.Context, conns *codeinventory.ConnectionStore, conn codeinventory.Connection, withRepos bool) (codeConnectionView, error) {
	v := codeConnectionView{
		ID: conn.ID, Name: conn.Name, Provider: conn.Provider, BaseURL: conn.BaseURL, CredentialRef: conn.CredentialRef,
		Owners: conn.Owners, Include: conn.Include, Exclude: conn.Exclude, IncludeArchived: conn.IncludeArchived,
		IncludeForks: conn.IncludeForks, MaxRepos: conn.MaxRepos, Schedule: conn.Schedule, MaxArchiveMB: conn.MaxArchiveMB,
		Enabled: conn.Enabled, LastListingStatus: conn.LastListingStatus, LastListingAt: conn.LastListingAt,
		LastListingErrorClass: conn.LastListingErrorClass, CreatedAt: conn.CreatedAt, UpdatedAt: conn.UpdatedAt,
	}
	if conn.ScheduleHour != nil {
		v.ScheduleHour = *conn.ScheduleHour
	}
	links, err := conns.ListRepos(ctx, conn.Tenant, conn.ID)
	if err != nil {
		return v, err
	}
	v.RepositoryCount = len(links)
	for _, l := range links {
		if l.NotVisible {
			v.NotVisibleCount++
		}
		if withRepos {
			v.Repositories = append(v.Repositories, codeRepoLinkView{
				Repository: l.RepoFullName, SourceID: l.SourceID, DefaultBranch: l.DefaultBranch, NotVisible: l.NotVisible,
				LastCommit: l.LastScheduledCommit, LastScheduled: l.LastScheduledAt, ConsecMisses: l.ConsecutiveMisses,
				ScannerVersion: l.LastScannerVersion, RulesetVersion: l.LastRulesetVersion,
			})
		}
	}
	return v, nil
}

// connectionSummary is the audit detail: names and settings, never a token.
func connectionSummary(conn codeinventory.Connection, tokenReplaced bool) string {
	hour := 0
	if conn.ScheduleHour != nil {
		hour = *conn.ScheduleHour
	}
	b, err := json.Marshal(map[string]any{
		"name": conn.Name, "provider": conn.Provider, "base_url": conn.BaseURL, "credential_ref": conn.CredentialRef,
		"owners": conn.Owners, "include": conn.Include, "exclude": conn.Exclude, "include_archived": conn.IncludeArchived,
		"include_forks": conn.IncludeForks, "max_repos": conn.MaxRepos, "schedule": conn.Schedule, "schedule_hour": hour,
		"max_archive_mb": conn.MaxArchiveMB, "enabled": conn.Enabled, "token_replaced": tokenReplaced,
	})
	if err != nil {
		return ""
	}
	return string(b)
}

// ---- requests ----

// connectionRequest is the body of create and update. Every field is a
// pointer so an update changes only what it names.
type connectionRequest struct {
	Name            *string   `json:"name"`
	Provider        *string   `json:"provider"`
	BaseURL         *string   `json:"base_url"`
	Token           *string   `json:"token"`
	CredentialRef   *string   `json:"credential_ref"`
	Owners          *[]string `json:"owners"`
	Include         *[]string `json:"include"`
	Exclude         *[]string `json:"exclude"`
	IncludeArchived *bool     `json:"include_archived"`
	IncludeForks    *bool     `json:"include_forks"`
	MaxRepos        *int      `json:"max_repos"`
	Schedule        *string   `json:"schedule"`
	ScheduleHour    *int      `json:"schedule_hour"`
	MaxArchiveMB    *int      `json:"max_archive_mb"`
	Enabled         *bool     `json:"enabled"`
}

func decodeConnectionRequest(w http.ResponseWriter, r *http.Request) (connectionRequest, bool) {
	var req connectionRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, codeConnectionBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		if !rejectOversizeBody(w, err) {
			writeBadRequestJSON(w, "invalid request body") // the decoder's text can quote the token
		}
		return req, false
	}
	return req, true
}

func (req connectionRequest) apply(in codeinventory.ConnectionInput) codeinventory.ConnectionInput {
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	setList := func(dst *[]string, v *[]string) {
		if v != nil {
			*dst = *v
		}
	}
	setBool := func(dst *bool, v *bool) {
		if v != nil {
			*dst = *v
		}
	}
	set(&in.Name, req.Name)
	set(&in.Provider, req.Provider)
	set(&in.BaseURL, req.BaseURL)
	set(&in.CredentialRef, req.CredentialRef)
	set(&in.Schedule, req.Schedule)
	setList(&in.Owners, req.Owners)
	setList(&in.Include, req.Include)
	setList(&in.Exclude, req.Exclude)
	setBool(&in.IncludeArchived, req.IncludeArchived)
	setBool(&in.IncludeForks, req.IncludeForks)
	setBool(&in.Enabled, req.Enabled)
	if req.MaxRepos != nil {
		in.MaxRepos = *req.MaxRepos
	}
	if req.MaxArchiveMB != nil {
		in.MaxArchiveMB = *req.MaxArchiveMB
	}
	if req.ScheduleHour != nil {
		h := *req.ScheduleHour
		in.ScheduleHour = &h
	}
	return in
}

func validateCodeToken(tok string) error {
	switch {
	case tok == "":
		return errors.New("token is empty")
	case len(tok) > codeTokenMax:
		return errors.New("token is too long")
	case strings.ContainsFunc(tok, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }):
		return errors.New("token holds spaces or control characters")
	}
	return nil
}

// validateBaseURL keeps a connection from pointing the hub at a URL that
// carries credentials or a query. Private addresses stay reachable (self-hosted
// forges live on LANs) and egress policy still applies when the client dials.
func validateBaseURL(raw string) error {
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	switch {
	case err != nil || u.Host == "":
		return errors.New("base_url is not a valid URL")
	case u.Scheme != "https":
		return errors.New("base_url must be an https URL")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		return errors.New("base_url must not carry credentials, a query or a fragment")
	}
	return nil
}

func checkConnectionInput(in codeinventory.ConnectionInput) error {
	if err := validateBaseURL(in.BaseURL); err != nil {
		return errors.Join(codeinventory.ErrInvalidConnection, err)
	}
	if in.Provider == codeinventory.ProviderGitea && in.BaseURL == "" {
		return errors.Join(codeinventory.ErrInvalidConnection, errors.New("base_url is required for gitea"))
	}
	return nil
}

// ---- credentials ----

func (c *codeConnections) credentialStore() OutboundCredentialStore {
	if c.svc == nil {
		return nil
	}
	return c.svc.creds
}

// codeCredentialMeta checks a credential the tenant may bind: it exists, is an
// api_token and belongs to exactly that tenant. Failures are uniform.
func codeCredentialMeta(ctx context.Context, creds OutboundCredentialStore, tenant, ref string) (OutboundCredentialMeta, error) {
	if creds == nil {
		return OutboundCredentialMeta{}, errCodeCredential
	}
	meta, err := creds.Get(ctx, ref)
	if err != nil || cryptoTenant(meta.Tenant) != cryptoTenant(tenant) || meta.CredentialType != CredentialTypeAPIToken {
		return OutboundCredentialMeta{}, errCodeCredential
	}
	return meta, nil
}

func newCodeCredentialID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return codeCredentialPrefix + hex.EncodeToString(b), nil
}

// storeToken seals the token in the outbound credential store and returns the
// reference to keep. With no store the token is refused: it is never kept
// anywhere else.
func (c *codeConnections) storeToken(ctx context.Context, tenant, connName, token string) (string, error) {
	creds := c.credentialStore()
	if creds == nil {
		return "", errors.New("the credential store is not available")
	}
	id, err := newCodeCredentialID()
	if err != nil {
		return "", err
	}
	if _, err := creds.Create(ctx, id, "git connection "+connName, CredentialTypeAPIToken, tenant, []byte(token)); err != nil {
		// The store's text is dropped: it sits next to the plaintext and this
		// error reaches the log.
		return "", errCredentialSeal
	}
	return id, nil
}

// dropOwnedCredential deletes a credential only when this API made it.
func (c *codeConnections) dropOwnedCredential(ctx context.Context, ref string) {
	creds := c.credentialStore()
	if creds == nil || !strings.HasPrefix(ref, codeCredentialPrefix) {
		return
	}
	if err := creds.Delete(ctx, ref); err != nil && !errors.Is(err, errOutboundCredentialNotFound) {
		logging.Warnf("code connections: could not remove credential %s", ref)
	}
}

// ---- handlers ----

func (c *codeConnections) writeError(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, codeinventory.ErrInvalidConnection), errors.Is(err, errCodeCredential):
		writeBadRequestJSON(w, err.Error())
	case errors.Is(err, codeinventory.ErrDuplicateConnection):
		writeConflict(w, err.Error())
	case errors.Is(err, codeinventory.ErrNotFound):
		writeNotFound(w, "code connection not found")
	default:
		return false
	}
	return true
}

// writeListingError answers a failed listing with its class. The provider
// being at fault is a 502; a credential or connection the hub cannot use is a
// 409. The message carries the class word only, never provider text. It
// returns false for the internal class, which stays the opaque 503.
func (c *codeConnections) writeListingError(w http.ResponseWriter, r *http.Request, pd AuthPrincipal, action, id string, le *codeinventory.ListingError) bool {
	// The scheduler already logged the scrubbed detail; only the class repeats here.
	logging.Warnf("code connections %s: listing failed: %s", action, le.Class)
	var status int
	var code string
	switch le.Class {
	case cryptoinventory.ClassCredential, cryptoinventory.ClassInvalidSource:
		status, code = http.StatusConflict, "conflict"
	case cryptoinventory.ClassAccessDenied, cryptoinventory.ClassUnreachable, cryptoinventory.ClassTimeout:
		status, code = http.StatusBadGateway, "bad_gateway"
	default:
		return false
	}
	emitAuditEvent(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeFailure)
	writeErrorEnvelope(w, status, code, "repository listing failed: "+le.Class)
	return true
}

func (c *codeConnections) fail(w http.ResponseWriter, r *http.Request, pd AuthPrincipal, action, id string, err error) {
	emitAuditEvent(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeFailure)
	if !c.writeError(w, err) {
		c.unavailable(w, r, pd, action, id, err)
	}
}

func (c *codeConnections) list(w http.ResponseWriter, r *http.Request) {
	const action = "code_connection.list"
	pd, conns, _, ok := c.gate(w, r, action, "connections", false)
	if !ok {
		return
	}
	list, err := conns.List(r.Context(), cryptoTenant(pd.Tenant))
	views := make([]codeConnectionView, 0, len(list))
	for i := 0; err == nil && i < len(list); i++ {
		var v codeConnectionView
		if v, err = c.view(r.Context(), conns, list[i], false); err == nil {
			views = append(views, v)
		}
	}
	if err != nil {
		c.unavailable(w, r, pd, action, "connections", err)
		return
	}
	emitAuditEvent(r, c.audit, pd.ID, action, resConnection, "connections", AuditOutcomeSuccess)
	writeJSONData(w, views)
}

func (c *codeConnections) get(w http.ResponseWriter, r *http.Request, id string) {
	const action = "code_connection.get"
	pd, conns, _, ok := c.gate(w, r, action, id, false)
	if !ok {
		return
	}
	conn, err := conns.Get(r.Context(), cryptoTenant(pd.Tenant), id)
	var v codeConnectionView
	if err == nil {
		v, err = c.view(r.Context(), conns, conn, true)
	}
	if err != nil {
		c.fail(w, r, pd, action, id, err)
		return
	}
	emitAuditEvent(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeSuccess)
	writeJSONData(w, v)
}

func (c *codeConnections) create(w http.ResponseWriter, r *http.Request) {
	const action = "code_connection.create"
	pd, conns, _, ok := c.gate(w, r, action, "connections", true)
	if !ok {
		return
	}
	req, ok := decodeConnectionRequest(w, r)
	if !ok {
		emitAuditEvent(r, c.audit, pd.ID, action, resConnection, "connections", AuditOutcomeFailure)
		return
	}
	tenant := cryptoTenant(pd.Tenant)
	in := req.apply(codeinventory.ConnectionInput{Enabled: true})
	hasToken := req.Token != nil && strings.TrimSpace(*req.Token) != ""
	var err error
	switch {
	case hasToken && in.CredentialRef != "":
		err = errors.Join(codeinventory.ErrInvalidConnection, errors.New("give a token or a credential_ref, not both"))
	case !hasToken && in.CredentialRef == "":
		err = errors.Join(codeinventory.ErrInvalidConnection, errors.New("a token or a credential_ref is required"))
	case hasToken:
		err = validateCodeToken(strings.TrimSpace(*req.Token))
		if err != nil {
			err = errors.Join(codeinventory.ErrInvalidConnection, err)
		}
	default:
		_, err = codeCredentialMeta(r.Context(), c.credentialStore(), tenant, in.CredentialRef)
	}
	if err == nil {
		err = checkConnectionInput(in)
	}
	created := false
	if err == nil && hasToken {
		if in.CredentialRef, err = c.storeToken(r.Context(), tenant, in.Name, strings.TrimSpace(*req.Token)); err == nil {
			created = true
		}
	}
	var conn codeinventory.Connection
	if err == nil {
		conn, err = conns.Create(r.Context(), tenant, in, time.Now())
	}
	if err != nil {
		if created {
			c.dropOwnedCredential(r.Context(), in.CredentialRef)
		}
		c.fail(w, r, pd, action, "connections", err)
		return
	}
	v, err := c.view(r.Context(), conns, conn, false)
	if err != nil {
		c.unavailable(w, r, pd, action, conn.ID, err)
		return
	}
	emitAuditEventDetail(r, c.audit, pd.ID, action, resConnection, conn.ID, AuditOutcomeSuccess, connectionSummary(conn, hasToken))
	writeJSONStatus(w, http.StatusCreated, struct {
		Data codeConnectionView `json:"data"`
	}{Data: v})
}

func (c *codeConnections) update(w http.ResponseWriter, r *http.Request, id string) {
	const action = "code_connection.update"
	pd, conns, _, ok := c.gate(w, r, action, id, true)
	if !ok {
		return
	}
	tenant := cryptoTenant(pd.Tenant)
	current, err := conns.Get(r.Context(), tenant, id)
	if err != nil {
		c.fail(w, r, pd, action, id, err)
		return
	}
	req, ok := decodeConnectionRequest(w, r)
	if !ok {
		emitAuditEvent(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeFailure)
		return
	}
	next := req.apply(current.ConnectionInput)
	hasToken := req.Token != nil && strings.TrimSpace(*req.Token) != ""
	newRef := req.CredentialRef != nil && next.CredentialRef != current.CredentialRef
	switch {
	case hasToken && req.CredentialRef != nil && strings.TrimSpace(*req.CredentialRef) != "":
		err = errors.Join(codeinventory.ErrInvalidConnection, errors.New("give a token or a credential_ref, not both"))
	case next.Provider != current.Provider || next.BaseURL != current.BaseURL:
		// The stored token must not follow a connection to a host the caller picked.
		if !hasToken && !newRef {
			err = errors.Join(codeinventory.ErrInvalidConnection, errors.New("changing provider or base_url needs a new token or credential_ref"))
		}
	}
	if err == nil && hasToken {
		if err = validateCodeToken(strings.TrimSpace(*req.Token)); err != nil {
			err = errors.Join(codeinventory.ErrInvalidConnection, err)
		}
	}
	if err == nil && newRef && !hasToken {
		if next.CredentialRef == "" {
			err = errors.Join(codeinventory.ErrInvalidConnection, errors.New("credential_ref cannot be cleared"))
		} else {
			_, err = codeCredentialMeta(r.Context(), c.credentialStore(), tenant, next.CredentialRef)
		}
	}
	if err == nil {
		err = checkConnectionInput(next)
	}
	created := false
	if err == nil && hasToken {
		if next.CredentialRef, err = c.storeToken(r.Context(), tenant, next.Name, strings.TrimSpace(*req.Token)); err == nil {
			created = true
		}
	}
	var updated codeinventory.Connection
	if err == nil {
		updated, err = conns.Update(r.Context(), tenant, id, next, time.Now())
	}
	if err != nil {
		if created {
			c.dropOwnedCredential(r.Context(), next.CredentialRef)
		}
		c.fail(w, r, pd, action, id, err)
		return
	}
	if updated.CredentialRef != current.CredentialRef {
		c.dropOwnedCredential(r.Context(), current.CredentialRef)
	}
	v, err := c.view(r.Context(), conns, updated, true)
	if err != nil {
		c.unavailable(w, r, pd, action, id, err)
		return
	}
	summary, _ := json.Marshal(map[string]string{"from": connectionSummary(current, false), "to": connectionSummary(updated, hasToken)})
	emitAuditEventDetail(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeSuccess, string(summary))
	writeJSONData(w, v)
}

func (c *codeConnections) remove(w http.ResponseWriter, r *http.Request, id string) {
	const action = "code_connection.delete"
	pd, conns, _, ok := c.gate(w, r, action, id, true)
	if !ok {
		return
	}
	tenant := cryptoTenant(pd.Tenant)
	current, err := conns.Get(r.Context(), tenant, id)
	if err == nil {
		err = conns.Delete(r.Context(), tenant, id)
	}
	if err != nil {
		c.fail(w, r, pd, action, id, err)
		return
	}
	c.dropOwnedCredential(r.Context(), current.CredentialRef)
	emitAuditEventDetail(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeSuccess, connectionSummary(current, false))
	w.WriteHeader(http.StatusNoContent)
}

// ---- test ----

type codeOwnerResult struct {
	Owner      string `json:"owner"`
	Listed     int    `json:"listed"`
	Matched    int    `json:"matched"`
	ErrorClass string `json:"error_class,omitempty"`
}

type codeWarning struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

type codeTestResult struct {
	OK             bool              `json:"ok"`
	ErrorClass     string            `json:"error_class,omitempty"`
	TokenCanWrite  bool              `json:"token_can_write"`
	WriteKnown     bool              `json:"write_known"`
	WriteDetection string            `json:"write_detection,omitempty"`
	Owners         []codeOwnerResult `json:"owners"`
	Matched        int               `json:"matched"`
	Capped         bool              `json:"capped"`
	Warnings       []codeWarning     `json:"warnings"`
}

// classOf reduces a provider error to a fixed class word. The message is
// dropped: provider text can quote paths, hosts or request detail.
func classOf(err error) string {
	var ce *cryptoinventory.ClassedError
	if errors.As(err, &ce) {
		return ce.Class
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return cryptoinventory.ClassTimeout
	}
	return cryptoinventory.ClassInternal
}

func (c *codeConnections) providerClient(cfg gitprovider.Config) (gitprovider.Client, error) {
	if c.opts.NewClient != nil {
		return c.opts.NewClient(cfg)
	}
	return gitprovider.New(cfg)
}

func (c *codeConnections) resolveToken(ctx context.Context, conn codeinventory.Connection) (string, error) {
	return resolveCodeToken(ctx, c.credentialStore(), conn)
}

func (c *codeConnections) test(w http.ResponseWriter, r *http.Request, id string) {
	const action = "code_connection.test"
	pd, conns, _, ok := c.gate(w, r, action, id, true)
	if !ok {
		return
	}
	conn, err := conns.Get(r.Context(), cryptoTenant(pd.Tenant), id)
	if err != nil {
		c.fail(w, r, pd, action, id, err)
		return
	}
	res := codeTestResult{Owners: []codeOwnerResult{}, Warnings: []codeWarning{}}
	token, err := c.resolveToken(r.Context(), conn)
	if err != nil {
		c.fail(w, r, pd, action, id, err)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), codeTestTimeout)
	defer cancel()
	cli, err := c.providerClient(gitprovider.Config{
		Provider: conn.Provider, BaseURL: conn.BaseURL, Token: token, MaxArchiveMB: conn.MaxArchiveMB,
	})
	if err != nil {
		res.ErrorClass = cryptoinventory.ClassInvalidSource
	} else {
		c.probe(ctx, cli, conn, &res)
	}
	outcome := AuditOutcomeSuccess
	if !res.OK {
		outcome = AuditOutcomeFailure
	}
	detail, _ := json.Marshal(map[string]any{"ok": res.OK, "error_class": res.ErrorClass, "matched": res.Matched, "token_can_write": res.TokenCanWrite})
	emitAuditEventDetail(r, c.audit, pd.ID, action, resConnection, id, outcome, string(detail))
	writeJSONData(w, res)
}

func (c *codeConnections) probe(ctx context.Context, cli gitprovider.Client, conn codeinventory.Connection, res *codeTestResult) {
	info, err := cli.TokenInfo(ctx)
	if err != nil {
		res.ErrorClass = classOf(err)
		return
	}
	res.WriteKnown, res.WriteDetection = info.WriteKnown, info.Detection
	// When the provider cannot report the token's scope, CanWrite is only the
	// account's role on the repositories: claiming "token can write" from it
	// warned on read-only tokens (W45-15), so that case gets the softer note.
	switch {
	case !info.WriteKnown:
		res.Warnings = append(res.Warnings, codeWarning{
			Code:    WarnTokenScopeUnverified,
			Message: "the provider does not report this token's scope; use a read-only token",
		})
	case info.CanWrite:
		res.TokenCanWrite = true
		res.Warnings = append(res.Warnings, codeWarning{
			Code:    WarnTokenCanWrite,
			Message: "this token can write to repositories; scheduled scans only read, so use a token with read access only",
		})
	}
	failed := false
	for _, owner := range conn.Owners {
		o := codeOwnerResult{Owner: owner}
		repos, err := cli.ListRepos(ctx, owner, conn.MaxRepos)
		if err != nil {
			o.ErrorClass = classOf(err)
			failed = true
			if res.ErrorClass == "" {
				res.ErrorClass = o.ErrorClass
			}
		}
		o.Listed = len(repos)
		for _, repo := range repos {
			if conn.Matches(repo) {
				o.Matched++
			}
		}
		res.Matched += o.Matched
		res.Owners = append(res.Owners, o)
	}
	res.Capped = res.Matched > conn.MaxRepos
	res.OK = !failed
}

// ---- scan ----

type scanNowRequest struct {
	Repository string `json:"repository"`
}

func (c *codeConnections) scan(w http.ResponseWriter, r *http.Request, id string) {
	const action = "code_connection.scan"
	pd, conns, _, ok := c.gate(w, r, action, id, true)
	if !ok {
		return
	}
	tenant := cryptoTenant(pd.Tenant)
	if _, err := conns.Get(r.Context(), tenant, id); err != nil {
		c.fail(w, r, pd, action, id, err)
		return
	}
	var req scanNowRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, codeConnectionBodyMax))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil && !errors.Is(err, io.EOF) {
		emitAuditEvent(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeFailure)
		if !rejectOversizeBody(w, err) {
			writeBadRequestJSON(w, "invalid request body")
		}
		return
	}
	if c.opts.Enqueuer == nil {
		c.notSupported(w, r, pd, action, id, "the scan scheduler is not running on this hub")
		return
	}
	jobs, err := c.opts.Enqueuer.EnqueueNow(r.Context(), tenant, id, strings.TrimSpace(req.Repository))
	if errors.Is(err, codeinventory.ErrSchedulerDisabled) {
		c.notSupported(w, r, pd, action, id, "scheduled code scans are off; set "+configKeyCodeScanEnabled)
		return
	}
	var le *codeinventory.ListingError
	if errors.As(err, &le) && c.writeListingError(w, r, pd, action, id, le) {
		return
	}
	if err != nil {
		c.fail(w, r, pd, action, id, err)
		return
	}
	views := make([]codeJobView, 0, len(jobs))
	for _, j := range jobs {
		views = append(views, jobView(j))
	}
	detail, _ := json.Marshal(map[string]any{"repository": strings.TrimSpace(req.Repository), "queued": len(jobs)})
	emitAuditEventDetail(r, c.audit, pd.ID, action, resConnection, id, AuditOutcomeSuccess, string(detail))
	writeJSONStatus(w, http.StatusAccepted, struct {
		Data struct {
			Queued int           `json:"queued"`
			Jobs   []codeJobView `json:"jobs"`
		} `json:"data"`
	}{Data: struct {
		Queued int           `json:"queued"`
		Jobs   []codeJobView `json:"jobs"`
	}{Queued: len(views), Jobs: views}})
}

// ---- jobs ----

type codeJobView struct {
	ID             string `json:"id"`
	ConnectionID   string `json:"connection_id"`
	Repository     string `json:"repository"`
	SourceID       string `json:"source_id,omitempty"`
	Commit         string `json:"commit,omitempty"`
	Status         string `json:"status"`
	ErrorClass     string `json:"error_class,omitempty"`
	Files          int64  `json:"files"`
	Bytes          int64  `json:"bytes"`
	SkippedLinks   int    `json:"skipped_links"`
	SkippedSpecial int    `json:"skipped_special"`
	SkippedLarge   int    `json:"skipped_large"`
	Submodules     int    `json:"submodules"`
	LFSPointers    int    `json:"lfs_pointers"`
	Findings       int    `json:"findings"`
	ScannerVersion string `json:"scanner_version,omitempty"`
	RulesetVersion string `json:"ruleset_version,omitempty"`
	QueuedAt       string `json:"queued_at"`
	StartedAt      string `json:"started_at,omitempty"`
	FinishedAt     string `json:"finished_at,omitempty"`
}

func jobView(j codeinventory.Job) codeJobView {
	return codeJobView{
		ID: j.ID, ConnectionID: j.ConnectionID, Repository: j.Repo, SourceID: j.SourceID, Commit: j.Commit, Status: j.Status,
		ErrorClass: j.ErrorClass, Files: j.Files, Bytes: j.Bytes, SkippedLinks: j.SkippedLinks, SkippedSpecial: j.SkippedSpecial,
		SkippedLarge: j.SkippedLarge, Submodules: j.Submodules, LFSPointers: j.LFSPointers, Findings: j.Findings,
		ScannerVersion: j.ScannerVersion, RulesetVersion: j.RulesetVersion, QueuedAt: j.QueuedAt, StartedAt: j.StartedAt, FinishedAt: j.FinishedAt,
	}
}

type codeFailureClass struct {
	ErrorClass string `json:"error_class"`
	Count      int    `json:"count"`
}

func validJobStatus(s string) bool {
	switch s {
	case codeinventory.JobQueued, codeinventory.JobRunning, codeinventory.JobOK, codeinventory.JobPartial,
		codeinventory.JobUnchanged, codeinventory.JobFailed:
		return true
	}
	return false
}

func (c *codeConnections) listJobs(w http.ResponseWriter, r *http.Request) {
	const action = "code_job.list"
	pd, _, jobs, ok := c.gate(w, r, action, "jobs", false)
	if !ok {
		return
	}
	q := r.URL.Query()
	f := codeinventory.JobFilter{ConnectionID: q.Get("connection"), Repo: q.Get("repository"), Status: q.Get("status"), ErrorClass: q.Get("error_class")}
	bad := ""
	if f.Status != "" && !validJobStatus(f.Status) {
		bad = "status must be queued, running, ok, partial, unchanged or failed"
	}
	if v := q.Get("limit"); v != "" && bad == "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			bad = "limit must be 1 to 500"
		}
		f.Limit = n
	}
	since := time.Now().Add(-codeJobsDefaultWindow)
	if v := q.Get("since"); v != "" && bad == "" {
		t, err := time.Parse(time.RFC3339, v)
		if err != nil {
			bad = "since must be an RFC 3339 time"
		}
		f.Since, since = t, t
	}
	if bad != "" {
		emitAuditEvent(r, c.audit, pd.ID, action, "code_job", "jobs", AuditOutcomeFailure)
		writeBadRequestJSON(w, bad)
		return
	}
	tenant := cryptoTenant(pd.Tenant)
	list, err := jobs.List(r.Context(), tenant, f)
	var counts []codeinventory.ClassCount
	if err == nil {
		// Failure counts are tenant-wide for the window, whatever the other filters.
		counts, err = jobs.CountByErrorClass(r.Context(), tenant, since)
	}
	if err != nil {
		c.unavailable(w, r, pd, action, "jobs", err)
		return
	}
	out := struct {
		Jobs            []codeJobView      `json:"jobs"`
		FailuresByClass []codeFailureClass `json:"failures_by_class"`
	}{Jobs: make([]codeJobView, 0, len(list)), FailuresByClass: make([]codeFailureClass, 0, len(counts))}
	for _, j := range list {
		out.Jobs = append(out.Jobs, jobView(j))
	}
	for _, k := range counts {
		out.FailuresByClass = append(out.FailuresByClass, codeFailureClass{ErrorClass: k.ErrorClass, Count: k.Count})
	}
	emitAuditEvent(r, c.audit, pd.ID, action, "code_job", "jobs", AuditOutcomeSuccess)
	writeJSONData(w, out)
}

// ---- repository scan mode ----

// repoScanMode is what the repository list shows of how a repository is
// scanned.
type repoScanMode struct {
	Mode          string
	ConnectionID  string
	LastUpload    string
	LastScheduled string
}

// scanModes resolves scan_mode, connection_id, last_upload and last_scheduled
// for repositories. Links are read once per tenant, keyed on the repository's
// own tenant, so an all-tenant listing never mixes them.
type scanModes struct {
	h     *codeHandlers
	links map[string]map[string]codeinventory.RepoLink // tenant -> source id -> link
}

func (h *codeHandlers) newScanModes() *scanModes {
	return &scanModes{h: h, links: map[string]map[string]codeinventory.RepoLink{}}
}

func (m *scanModes) tenantLinks(ctx context.Context, tenant string) (map[string]codeinventory.RepoLink, error) {
	if l, ok := m.links[tenant]; ok {
		return l, nil
	}
	out := map[string]codeinventory.RepoLink{}
	conns, err := m.h.connStore()
	if err != nil {
		return nil, err
	}
	list, err := conns.List(ctx, tenant)
	if err != nil {
		return nil, err
	}
	for _, conn := range list {
		links, err := conns.ListRepos(ctx, tenant, conn.ID)
		if err != nil {
			return nil, err
		}
		for _, l := range links {
			if l.SourceID == "" { // no scheduled scan has created the repository yet
				continue
			}
			if _, dup := out[l.SourceID]; !dup {
				out[l.SourceID] = l
			}
		}
	}
	m.links[tenant] = out
	return out, nil
}

func (m *scanModes) of(ctx context.Context, store *codeinventory.Store, repo codeinventory.Repository) (repoScanMode, error) {
	res := repoScanMode{Mode: "upload"}
	links, err := m.tenantLinks(ctx, repo.Tenant)
	if err != nil {
		return res, err
	}
	scans, err := store.Scans(ctx, cryptoinventory.Scope{Tenant: repo.Tenant}, repo.SourceID, codeScanListMax)
	if err != nil {
		return res, err
	}
	for _, s := range scans { // newest first
		if s.APIKeyID != ScheduledScanKeyID {
			res.LastUpload = s.CreatedAt
			break
		}
	}
	link, scheduled := links[repo.SourceID]
	if scheduled {
		res.ConnectionID, res.LastScheduled = link.ConnectionID, link.LastScheduledAt
	}
	switch {
	case scheduled && res.LastUpload != "":
		res.Mode = "both"
	case scheduled:
		res.Mode = "scheduled"
	}
	return res, nil
}

// connStore opens the connection store beside the code store.
func (h *codeHandlers) connStore() (*codeinventory.ConnectionStore, error) {
	h.connOnce.Do(func() {
		db, postgres := h.svc.Store.Handle()
		s := codeinventory.NewConnectionStore(db, postgres)
		if err := s.EnsureSchema(context.Background()); err != nil {
			h.connErr = err
			return
		}
		h.linkConns = s
	})
	return h.linkConns, h.connErr
}
