// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoinventory

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

const (
	ProviderAWS   = "aws"
	ProviderAzure = "azure"
	ProviderGCP   = "gcp"
	// ProviderRepository marks a source made by a code-scan upload (W42-11):
	// it has no collector, no credential and no schedule.
	ProviderRepository = "repository"
	// ProviderHost marks a source made by an agent's host report (W43-04): one
	// per agent, with no collector, no credential and no schedule.
	ProviderHost = "host"
	// ProviderVault is a HashiCorp Vault or OpenBao server (W44-11, D-366):
	// one provider for both, which share an API.
	ProviderVault = "vault"
)

// Services each provider's collector can read. eks, keyvault_secrets, aks,
// secretmanager and gke are opt-in: a source reads them only when its scope
// names them, because they need permissions older sources were not given.
var providerServices = map[string][]string{
	ProviderAWS:   {"kms", "s3", "ebs", "rds", "dynamodb", "secretsmanager", "sqs", "sns", "efs", "eks"},
	ProviderAzure: {"keyvault", "storage", "disks", "sql", "keyvault_secrets", "aks"},
	ProviderGCP:   {"kms", "storage", "disks", "bigquery", "sql", "secretmanager", "gke"},
	// server is seal status, keyring, rotation and audit devices.
	ProviderVault: {"server", "kv", "transit"},
}

// DefaultMaxVaultSecrets caps the KV secrets one Vault run reads; hitting it
// ends the run as partial.
const DefaultMaxVaultSecrets = 10000

// MaxVaultSecretsLimit is the highest cap a source may ask for.
const MaxVaultSecretsLimit = 200000

// ProviderServices lists the services a provider's source may read.
func ProviderServices(provider string) []string { return slices.Clone(providerServices[provider]) }

const (
	MinScheduleMinutes     = 15
	MaxScheduleMinutes     = 7 * 24 * 60
	DefaultScheduleMinutes = 360

	// EndpointAllowEnv lists the hosts a custom AWS endpoint may name, comma
	// separated, each a host or host:port.
	EndpointAllowEnv = "KRYPTKEEPER_CRYPTO_SOURCE_ENDPOINT_ALLOW"
)

// SourceScope says what a source reads. Every value that reaches a URL is
// held to a strict pattern by Validate.
type SourceScope struct {
	Regions        []string `json:"regions,omitempty"` // aws
	Services       []string `json:"services,omitempty"`
	SubscriptionID string   `json:"subscription_id,omitempty"` // azure
	VaultURLs      []string `json:"vault_urls,omitempty"`      // azure
	ProjectID      string   `json:"project_id,omitempty"`      // gcp
	KeyRings       []string `json:"key_rings,omitempty"`       // gcp
	Repository     string   `json:"repository,omitempty"`      // repository: host/owner/name
	AgentID        string   `json:"agent_id,omitempty"`        // host: the reporting agent
	// Vault: mounts to read and the KV path prefixes under them. No mounts
	// listed means every kv and transit mount sys/mounts shows.
	KVMounts      []string `json:"kv_mounts,omitempty"`
	TransitMounts []string `json:"transit_mounts,omitempty"`
	PathPrefixes  []string `json:"path_prefixes,omitempty"`
	MaxSecrets    int      `json:"max_secrets,omitempty"`
	// FromEnvironment marks a read-only source made from the 1.2 variables.
	FromEnvironment bool `json:"from_environment,omitempty"`
}

// Wants reports whether the scope reads a service; no list means all of them.
func (s SourceScope) Wants(service string) bool {
	return len(s.Services) == 0 || slices.Contains(s.Services, service)
}

// Source is one cloud account, subscription or project a tenant inventories.
type Source struct {
	ID       string      `json:"id"`
	Tenant   string      `json:"tenant"`
	Provider string      `json:"provider"`
	Name     string      `json:"name"`
	Scope    SourceScope `json:"scope"`
	// CredentialRef names an outbound credential; "" means the ambient identity.
	CredentialRef string `json:"credential_ref"`
	// CloudIdentity pins the account, subscription or project (D-330).
	CloudIdentity   string `json:"cloud_identity"`
	EndpointURL     string `json:"endpoint_url"`
	ScheduleMinutes int    `json:"schedule_minutes"`
	Enabled         bool   `json:"enabled"`
	LastRunAt       string `json:"last_run_at,omitempty"`
	LastStatus      string `json:"last_status"`
	LastErrorClass  string `json:"last_error_class"`
	// Facts are account-level settings the last run read, such as whether EBS
	// encrypts new volumes by default.
	Facts     Attributes `json:"facts"`
	CreatedAt string     `json:"created_at"`
	UpdatedAt string     `json:"updated_at"`
}

var (
	awsRegionRe    = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-\d{1,2}$`)
	awsAccountRe   = regexp.MustCompile(`^\d{12}$`)
	azureGUIDRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$`)
	azureVaultHost = regexp.MustCompile(`^[a-zA-Z0-9-]{3,127}\.(vault\.azure\.net|managedhsm\.azure\.net|vault\.usgovcloudapi\.net|vault\.azure\.cn)$`)
	gcpProjectRe   = regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`)
	// A Vault mount or KV prefix is a path under the API root; the collector's
	// allowlist holds it to the same shape.
	vaultPathRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}(/[A-Za-z0-9][A-Za-z0-9_.-]{0,63}){0,7}$`)
	vaultReserved = []string{"sys", "auth", "identity", "cubbyhole"}
	gcpKeyRingRe  = regexp.MustCompile(`^projects/[a-z][a-z0-9-]{4,28}[a-z0-9]/locations/[a-z0-9-]{2,40}/keyRings/[A-Za-z0-9_-]{1,63}$`)
)

// ErrInvalidSource wraps every validation refusal; the message names the field
// and never echoes its value.
var ErrInvalidSource = errors.New("invalid crypto source")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidSource, fmt.Sprintf(format, args...))
}

// EndpointAllowed reports whether raw is a bare http(s) origin whose host is on
// the allow list.
func EndpointAllowed(raw, allow string) bool {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return false
	}
	for _, entry := range strings.Split(allow, ",") {
		entry = strings.ToLower(strings.TrimSpace(entry))
		if entry == "" {
			continue
		}
		if entry == strings.ToLower(u.Host) || entry == strings.ToLower(u.Hostname()) {
			return true
		}
	}
	return false
}

// Validate checks a source against the allow list in force. It runs when a
// source is saved and again before every run.
func (s Source) Validate(endpointAllow string) error {
	services, ok := providerServices[s.Provider]
	if !ok {
		return invalid("provider must be aws, azure, gcp or vault")
	}
	name := strings.TrimSpace(s.Name)
	if name == "" || len(name) > 120 || strings.ContainsFunc(name, unicode.IsControl) {
		return invalid("name must be 1 to 120 printable characters")
	}
	if s.ScheduleMinutes < MinScheduleMinutes || s.ScheduleMinutes > MaxScheduleMinutes {
		return invalid("schedule_minutes must be between %d and %d", MinScheduleMinutes, MaxScheduleMinutes)
	}
	for _, svc := range s.Scope.Services {
		if !slices.Contains(services, svc) {
			return invalid("scope.services has a service this provider does not have")
		}
	}
	if s.EndpointURL != "" && s.Provider != ProviderVault {
		if s.Provider != ProviderAWS {
			return invalid("endpoint_url is supported for aws only")
		}
		if !EndpointAllowed(s.EndpointURL, endpointAllow) {
			return invalid("endpoint_url host is not listed in %s", EndpointAllowEnv)
		}
		if s.CredentialRef == "" {
			return invalid("endpoint_url needs a credential_ref; an ambient identity is never sent to a custom endpoint")
		}
	}
	switch s.Provider {
	case ProviderAWS:
		if len(s.Scope.Regions) == 0 || len(s.Scope.Regions) > 40 {
			return invalid("scope.regions needs 1 to 40 regions")
		}
		for _, r := range s.Scope.Regions {
			if !awsRegionRe.MatchString(r) {
				return invalid("scope.regions has a value that is not a region name")
			}
		}
		if s.CloudIdentity != "" && !awsAccountRe.MatchString(s.CloudIdentity) {
			return invalid("cloud_identity must be the 12-digit account id")
		}
	case ProviderAzure:
		sc := s.Scope
		if sc.SubscriptionID == "" && len(sc.VaultURLs) == 0 {
			return invalid("scope needs subscription_id or vault_urls")
		}
		if sc.SubscriptionID != "" && !azureGUIDRe.MatchString(sc.SubscriptionID) {
			return invalid("scope.subscription_id must be a subscription GUID")
		}
		if len(sc.VaultURLs) > 100 {
			return invalid("scope.vault_urls has more than 100 vaults")
		}
		for _, v := range sc.VaultURLs {
			// The bearer token goes to this host, so it must be a Key Vault.
			u, err := url.Parse(v)
			if err != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" ||
				(u.Scheme != "https" && u.Scheme != "http") {
				return invalid("scope.vault_urls must be https Key Vault addresses")
			}
			// The variable is the operator's own setting (1.2 accepted a
			// stand-in vault there); a tenant's source may name Azure only.
			if !sc.FromEnvironment && (u.Scheme != "https" || !azureVaultHost.MatchString(u.Host)) {
				return invalid("scope.vault_urls must be https Key Vault addresses")
			}
		}
		if !sc.FromEnvironment {
			if sc.SubscriptionID == "" {
				return invalid("scope.subscription_id is required")
			}
			if s.CloudIdentity != "" && !strings.EqualFold(s.CloudIdentity, sc.SubscriptionID) {
				return invalid("cloud_identity must equal scope.subscription_id")
			}
		}
	case ProviderVault:
		if err := s.validateVault(); err != nil {
			return err
		}
	case ProviderGCP:
		sc := s.Scope
		if !gcpProjectRe.MatchString(sc.ProjectID) {
			return invalid("scope.project_id must be a project id")
		}
		if len(sc.KeyRings) > 200 {
			return invalid("scope.key_rings has more than 200 key rings")
		}
		for _, r := range sc.KeyRings {
			if !gcpKeyRingRe.MatchString(r) {
				return invalid("scope.key_rings must be projects/{p}/locations/{l}/keyRings/{r} names")
			}
		}
		if s.CloudIdentity != "" && s.CloudIdentity != sc.ProjectID {
			return invalid("cloud_identity must equal scope.project_id")
		}
	}
	if s.CredentialRef == "" && !s.Scope.FromEnvironment {
		if s.Provider != ProviderAWS {
			return invalid("credential_ref is required")
		}
		// D-330: whoever the hub happens to be is only usable against a named account.
		if s.CloudIdentity == "" {
			return invalid("cloud_identity is required when no credential_ref is set")
		}
	}
	return nil
}

// ValidVaultMount reports whether m is a mount path the Vault collector may
// build a request from: plain segments, no dot segments, and not one of
// Vault's system mounts.
func ValidVaultMount(m string) bool {
	return vaultPathRe.MatchString(m) && !slices.Contains(vaultReserved, strings.SplitN(m, "/", 2)[0])
}

// validateVault holds a Vault source to a bare https origin and path-safe
// mounts. There is no ambient identity to fall back on and no http exception:
// the token goes to this host in a header.
func (s Source) validateVault() error {
	u, err := url.Parse(s.EndpointURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") ||
		u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return invalid("endpoint_url must be a bare https address")
	}
	if s.CredentialRef == "" {
		return invalid("credential_ref is required")
	}
	sc := s.Scope
	if len(sc.KVMounts) > 50 || len(sc.TransitMounts) > 50 || len(sc.PathPrefixes) > 200 {
		return invalid("scope lists too many mounts or prefixes")
	}
	for i, m := range slices.Concat(sc.KVMounts, sc.TransitMounts, sc.PathPrefixes) {
		isMount := i < len(sc.KVMounts)+len(sc.TransitMounts)
		if !vaultPathRe.MatchString(m) || isMount && slices.Contains(vaultReserved, strings.SplitN(m, "/", 2)[0]) {
			return invalid("scope.kv_mounts, transit_mounts and path_prefixes must be plain paths, not system mounts")
		}
		if slices.Contains(strings.Split(m, "/"), "..") || slices.Contains(strings.Split(m, "/"), ".") {
			return invalid("scope paths may not hold dot segments")
		}
	}
	if sc.MaxSecrets < 0 || sc.MaxSecrets > MaxVaultSecretsLimit {
		return invalid("scope.max_secrets must be between 0 and %d", MaxVaultSecretsLimit)
	}
	if s.CloudIdentity != "" && !strings.EqualFold(s.CloudIdentity, strings.ToLower(u.Host)) {
		return invalid("cloud_identity must equal the endpoint host")
	}
	return nil
}

const sourceSchema = `
CREATE TABLE IF NOT EXISTS crypto_sources (
    id               TEXT PRIMARY KEY,
    tenant           TEXT NOT NULL DEFAULT '',
    provider         TEXT NOT NULL CHECK (provider IN ('aws', 'azure', 'gcp', 'repository', 'host', 'vault')),
    name             TEXT NOT NULL,
    scope            TEXT NOT NULL,
    credential_ref   TEXT NOT NULL DEFAULT '',
    cloud_identity   TEXT NOT NULL DEFAULT '',
    endpoint_url     TEXT NOT NULL DEFAULT '',
    schedule_minutes INTEGER NOT NULL DEFAULT 360,
    enabled          BOOLEAN NOT NULL DEFAULT TRUE,
    last_run_at      TEXT,
    last_status      TEXT NOT NULL DEFAULT '',
    last_error_class TEXT NOT NULL DEFAULT '',
    facts            TEXT NOT NULL DEFAULT '{}',
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    UNIQUE (tenant, name)
);`

var (
	ErrSourceNotFound = errors.New("crypto source not found")
	ErrSourceExists   = errors.New("a crypto source with that name already exists")
)

const sourceColumns = `id, tenant, provider, name, scope, credential_ref, cloud_identity, endpoint_url, schedule_minutes,
	enabled, last_run_at, last_status, last_error_class, facts, created_at, updated_at`

func scanSource(row interface{ Scan(...any) error }) (Source, error) {
	var s Source
	var scope, facts string
	var lastRun sql.NullString
	if err := row.Scan(&s.ID, &s.Tenant, &s.Provider, &s.Name, &scope, &s.CredentialRef, &s.CloudIdentity, &s.EndpointURL,
		&s.ScheduleMinutes, &s.Enabled, &lastRun, &s.LastStatus, &s.LastErrorClass, &facts,
		&s.CreatedAt, &s.UpdatedAt); err != nil {
		return Source{}, err
	}
	s.LastRunAt = lastRun.String
	if err := json.Unmarshal([]byte(scope), &s.Scope); err != nil {
		return Source{}, fmt.Errorf("source %s scope: %w", s.ID, err)
	}
	s.Facts = Attributes{}
	if err := json.Unmarshal([]byte(facts), &s.Facts); err != nil {
		return Source{}, fmt.Errorf("source %s facts: %w", s.ID, err)
	}
	return s, nil
}

// CreateSource inserts a validated source. An empty ID is assigned.
func (s *Store) CreateSource(ctx context.Context, src Source, now time.Time) (Source, error) {
	if src.ID == "" {
		id, err := newID(now)
		if err != nil {
			return Source{}, err
		}
		src.ID = id
	}
	scope, err := json.Marshal(src.Scope)
	if err != nil {
		return Source{}, err
	}
	src.CreatedAt = now.UTC().Format(time.RFC3339)
	src.UpdatedAt = src.CreatedAt
	src.LastRunAt, src.LastStatus, src.LastErrorClass, src.Facts = "", "", "", Attributes{}
	if err := s.refuseDuplicateName(ctx, src); err != nil {
		return Source{}, err
	}
	_, err = s.db.ExecContext(ctx, s.q(`INSERT INTO crypto_sources (id, tenant, provider, name, scope, credential_ref,
		cloud_identity, endpoint_url, schedule_minutes, enabled, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`),
		src.ID, src.Tenant, src.Provider, src.Name, string(scope), src.CredentialRef, src.CloudIdentity, src.EndpointURL,
		src.ScheduleMinutes, src.Enabled, src.CreatedAt, src.UpdatedAt)
	if err != nil {
		return Source{}, fmt.Errorf("create crypto source: %w", err)
	}
	return src, nil
}

func (s *Store) refuseDuplicateName(ctx context.Context, src Source) error {
	var n int
	if err := s.db.QueryRowContext(ctx, s.q(`SELECT COUNT(*) FROM crypto_sources WHERE tenant = ? AND name = ? AND id <> ?`),
		src.Tenant, src.Name, src.ID).Scan(&n); err != nil {
		return err
	}
	if n > 0 {
		return ErrSourceExists
	}
	return nil
}

// UpdateSource replaces the operator-editable fields of a source in its tenant.
// Provider and tenant never change.
func (s *Store) UpdateSource(ctx context.Context, src Source, now time.Time) (Source, error) {
	scope, err := json.Marshal(src.Scope)
	if err != nil {
		return Source{}, err
	}
	if err := s.refuseDuplicateName(ctx, src); err != nil {
		return Source{}, err
	}
	res, err := s.db.ExecContext(ctx, s.q(`UPDATE crypto_sources SET name = ?, scope = ?, credential_ref = ?,
		cloud_identity = ?, endpoint_url = ?, schedule_minutes = ?, enabled = ?, updated_at = ? WHERE tenant = ? AND id = ?`),
		src.Name, string(scope), src.CredentialRef, src.CloudIdentity, src.EndpointURL, src.ScheduleMinutes, src.Enabled,
		now.UTC().Format(time.RFC3339), src.Tenant, src.ID)
	if err != nil {
		return Source{}, fmt.Errorf("update crypto source: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return Source{}, errors.Join(ErrSourceNotFound, err)
	}
	return s.GetSource(ctx, Scope{Tenant: src.Tenant}, src.ID)
}

// RecordFacts replaces the account-level facts of a source.
func (s *Store) RecordFacts(ctx context.Context, id string, facts Attributes) error {
	encoded, err := facts.encode()
	if err != nil {
		return fmt.Errorf("refused source facts: %w", err)
	}
	_, err = s.db.ExecContext(ctx, s.q(`UPDATE crypto_sources SET facts = ? WHERE id = ?`), encoded, id)
	return err
}

// runTimeFormat keeps milliseconds: a run that follows another within the same
// second must still change last_run_at, which clients watch to see a refresh end.
const runTimeFormat = "2006-01-02T15:04:05.000Z07:00"

// RecordRun stores a run's outcome, and the identity it saw when the source had
// no pin yet.
func (s *Store) RecordRun(ctx context.Context, id, status, errorClass, identity string, at time.Time) error {
	if _, err := s.db.ExecContext(ctx, s.q(`UPDATE crypto_sources SET last_run_at = ?, last_status = ?, last_error_class = ?
		WHERE id = ?`), at.UTC().Format(runTimeFormat), status, errorClass, id); err != nil {
		return err
	}
	if identity == "" {
		return nil
	}
	_, err := s.db.ExecContext(ctx, s.q(`UPDATE crypto_sources SET cloud_identity = ? WHERE id = ? AND cloud_identity = ''`), identity, id)
	return err
}

// GetSource returns one source visible in scope.
func (s *Store) GetSource(ctx context.Context, scope Scope, id string) (Source, error) {
	query := `SELECT ` + sourceColumns + ` FROM crypto_sources WHERE id = ?`
	args := []any{id}
	if !scope.All {
		query += ` AND tenant = ?`
		args = append(args, scope.Tenant)
	}
	src, err := scanSource(s.db.QueryRowContext(ctx, s.q(query), args...))
	if errors.Is(err, sql.ErrNoRows) {
		return Source{}, ErrSourceNotFound
	}
	return src, err
}

// ListSources returns the sources visible in scope, by name.
func (s *Store) ListSources(ctx context.Context, scope Scope) ([]Source, error) {
	query := `SELECT ` + sourceColumns + ` FROM crypto_sources`
	var args []any
	if !scope.All {
		query += ` WHERE tenant = ?`
		args = append(args, scope.Tenant)
	}
	rows, err := s.db.QueryContext(ctx, s.q(query+` ORDER BY name, id`), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Source{}
	for rows.Next() {
		src, err := scanSource(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, src)
	}
	return out, rows.Err()
}

// DeleteSource removes a source and everything it collected.
func (s *Store) DeleteSource(ctx context.Context, tenant, id string) error {
	res, err := s.db.ExecContext(ctx, s.q(`DELETE FROM crypto_sources WHERE tenant = ? AND id = ?`), tenant, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return errors.Join(ErrSourceNotFound, err)
	}
	return s.DeleteInventory(ctx, tenant, id)
}
