// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"kryptkeeper/internal/cryptoinventory"
	cryptoaws "kryptkeeper/internal/cryptoinventory/aws"
	cryptoazure "kryptkeeper/internal/cryptoinventory/azure"
	cryptogcp "kryptkeeper/internal/cryptoinventory/gcp"
	cryptovault "kryptkeeper/internal/cryptoinventory/vault"
	"kryptkeeper/internal/logging"
)

// W41-03 (D-339): the hub side of the crypto inventory sources — storage,
// the from-environment sources that keep the 1.2 variables working,
// credential resolution and the refresh audit row.

const haLockCryptoScheduler = "crypto-source-scheduler"

// newCryptoInventoryStoreFromEnv opens the crypto inventory beside the
// findings it feeds.
func newCryptoInventoryStoreFromEnv() (*cryptoinventory.Store, error) {
	state := newDBProviderState[*cryptoinventory.Store](
		"crypto-inventory",
		func() (string, error) {
			return resolveSQLiteDSNFromEnv("APP_CRYPTO_DB_DSN", "KRYPTKEEPER_DATA_DIR", "kryptkeeper.db")
		},
		func() string {
			return resolvePostgresDSNFromEnv("APP_CRYPTO_DB_DSN", "KRYPTKEEPER_DB_DSN", "DATABASE_URL")
		},
		fmt.Errorf("postgres mode requires APP_CRYPTO_DB_DSN, KRYPTKEEPER_DB_DSN, or DATABASE_URL"),
		func(db *sql.DB) *cryptoinventory.Store { return cryptoinventory.NewStore(db, false) },
		func(db *sql.DB) *cryptoinventory.Store { return cryptoinventory.NewStore(db, true) },
	)
	if state.openErr != nil || state.store == nil {
		return nil, state.openErr
	}
	if err := state.store.EnsureSchema(context.Background()); err != nil {
		return nil, err
	}
	return state.store, nil
}

// cryptoTenant is the tenant stamp of crypto inventory rows: the default
// tenant is "".
func cryptoTenant(tenant string) string {
	if tenant == DefaultTenant {
		return ""
	}
	return tenant
}

// environmentCryptoSources describes the read-only sources the 1.2 variables
// stand for. They read the key service only, so no new cloud permission is
// needed to keep the 1.2 inventory.
func environmentCryptoSources() []cryptoinventory.Source {
	base := func(provider, name string, scope cryptoinventory.SourceScope) cryptoinventory.Source {
		scope.FromEnvironment = true
		return cryptoinventory.Source{
			ID: "env-" + provider, Provider: provider, Name: name, Scope: scope,
			ScheduleMinutes: cryptoinventory.DefaultScheduleMinutes, Enabled: true,
		}
	}
	var out []cryptoinventory.Source
	if region := firstNonEmptyEnv("AWS_REGION", "AWS_DEFAULT_REGION"); region != "" {
		out = append(out, base(cryptoinventory.ProviderAWS, "AWS (from environment)",
			cryptoinventory.SourceScope{Regions: []string{region}, Services: []string{"kms"}}))
	}
	if vault := strings.TrimSpace(os.Getenv("AZURE_KEYVAULT_URL")); vault != "" && strings.TrimSpace(os.Getenv("AZURE_ACCESS_TOKEN")) != "" {
		out = append(out, base(cryptoinventory.ProviderAzure, "Azure Key Vault (from environment)",
			cryptoinventory.SourceScope{VaultURLs: []string{vault}, Services: []string{"keyvault"}}))
	}
	if ring := strings.TrimSpace(os.Getenv("GCP_KMS_KEYRING")); ring != "" && strings.TrimSpace(os.Getenv("GOOGLE_ACCESS_TOKEN")) != "" {
		project := ""
		if parts := strings.Split(ring, "/"); len(parts) > 1 && parts[0] == "projects" {
			project = parts[1]
		}
		out = append(out, base(cryptoinventory.ProviderGCP, "Google Cloud KMS (from environment)",
			cryptoinventory.SourceScope{ProjectID: project, KeyRings: []string{ring}, Services: []string{"kms"}}))
	}
	return out
}

// syncEnvironmentCryptoSources makes the stored from-environment sources match
// the variables at start-up: created, updated when the scope changed, removed
// with their inventory when the variable went away.
func syncEnvironmentCryptoSources(ctx context.Context, store *cryptoinventory.Store, now time.Time) error {
	wanted := map[string]cryptoinventory.Source{}
	for _, src := range environmentCryptoSources() {
		wanted[src.ID] = src
	}
	existing, err := store.ListSources(ctx, cryptoinventory.Scope{All: true})
	if err != nil {
		return err
	}
	var errs []error
	for _, have := range existing {
		if !have.Scope.FromEnvironment {
			continue
		}
		want, ok := wanted[have.ID]
		delete(wanted, have.ID)
		switch {
		case !ok:
			errs = append(errs, store.DeleteSource(ctx, have.Tenant, have.ID))
		case !slices.Equal(have.Scope.Regions, want.Scope.Regions) || !slices.Equal(have.Scope.VaultURLs, want.Scope.VaultURLs) ||
			!slices.Equal(have.Scope.KeyRings, want.Scope.KeyRings):
			// A different place may be a different account: start the pin again.
			errs = append(errs, store.DeleteSource(ctx, have.Tenant, have.ID))
			_, err := store.CreateSource(ctx, want, now)
			errs = append(errs, err)
		}
	}
	for _, src := range wanted {
		if err := src.Validate(os.Getenv(cryptoinventory.EndpointAllowEnv)); err != nil {
			logging.Warnf("crypto inventory: %s not created: %v", src.ID, err)
			continue
		}
		_, err := store.CreateSource(ctx, src, now)
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

var errCryptoCredential = errors.New("credential_ref does not name a cloud credential of this tenant")

// cryptoCredentialUsable reports whether a tenant may bind the credential: it
// exists, is a cloud credential and belongs to exactly that tenant. Failures
// are uniform, so the answer discloses nothing about other tenants.
func cryptoCredentialUsable(ctx context.Context, creds OutboundCredentialStore, tenant, provider, ref string) error {
	_, err := cryptoCredentialMeta(ctx, creds, tenant, provider, ref)
	return err
}

// cryptoCredentialMeta is cryptoCredentialUsable that also returns the
// credential's metadata. A Vault token is an api_token credential and AppRole
// is a JSON secret, so Vault alone accepts api_token; no cloud provider does.
func cryptoCredentialMeta(ctx context.Context, creds OutboundCredentialStore, tenant, provider, ref string) (OutboundCredentialMeta, error) {
	if creds == nil {
		return OutboundCredentialMeta{}, errCryptoCredential
	}
	meta, err := creds.Get(ctx, ref)
	typeOK := meta.CredentialType == CredentialTypeCloudIAM ||
		(provider == cryptoinventory.ProviderVault && meta.CredentialType == CredentialTypeAPIToken)
	if err != nil || cryptoTenant(meta.Tenant) != cryptoTenant(tenant) || !typeOK {
		return OutboundCredentialMeta{}, errCryptoCredential
	}
	return meta, nil
}

// cryptoCredentialResolver returns a source's secret for one run, checking
// tenancy again: a credential may have been replaced since the source was saved.
func cryptoCredentialResolver(creds OutboundCredentialStore) func(context.Context, cryptoinventory.Source) (cryptoinventory.Credentials, error) {
	return func(ctx context.Context, src cryptoinventory.Source) (cryptoinventory.Credentials, error) {
		var out cryptoinventory.Credentials
		if src.Scope.FromEnvironment {
			switch src.Provider {
			case cryptoinventory.ProviderAzure:
				out.Token = strings.TrimSpace(os.Getenv("AZURE_ACCESS_TOKEN"))
			case cryptoinventory.ProviderGCP:
				out.Token = strings.TrimSpace(os.Getenv("GOOGLE_ACCESS_TOKEN"))
			}
			return out, nil
		}
		if src.CredentialRef == "" {
			return out, nil
		}
		meta, err := cryptoCredentialMeta(ctx, creds, src.Tenant, src.Provider, src.CredentialRef)
		if err != nil {
			return out, err
		}
		raw, err := creds.Resolve(ctx, src.CredentialRef)
		if err != nil {
			return out, fmt.Errorf("resolve credential: %w", err)
		}
		// A bare Vault token is stored as the raw string; a JSON object
		// (token or AppRole) is read as for the cloud providers.
		if meta.CredentialType == CredentialTypeAPIToken && !json.Valid(raw) {
			if tok := strings.TrimSpace(string(raw)); tok != "" {
				return cryptoinventory.Credentials{Token: tok}, nil
			}
			return out, errors.New("credential holds no cloud secret")
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			// The decoder's message can quote the payload.
			return cryptoinventory.Credentials{}, errors.New("credential is not a JSON object")
		}
		// An empty object must not fall through to the ambient identity.
		if out == (cryptoinventory.Credentials{}) {
			return out, errors.New("credential holds no cloud secret")
		}
		return out, nil
	}
}

// cryptoRefreshReport audits one run: counts and outcome, never resource names.
func cryptoRefreshReport(audit AuditProvider) func(context.Context, cryptoinventory.RunReport) {
	return func(ctx context.Context, r cryptoinventory.RunReport) {
		if audit == nil {
			return
		}
		actorType, actor := "user", r.Trigger
		if r.Trigger == "schedule" {
			actorType, actor = "system", "crypto-source-scheduler"
		}
		outcome := AuditOutcomeSuccess
		if r.Status == cryptoinventory.StatusFailed {
			outcome = AuditOutcomeFailure
		}
		summary, err := json.Marshal(map[string]any{
			"source": r.Source.Name, "status": r.Status, "error_class": r.ErrorClass,
			"seen": r.Stats.Seen, "added": r.Stats.Added, "retired": r.Stats.Retired,
		})
		if err != nil {
			summary = []byte(`{}`)
		}
		tenant := r.Source.Tenant
		if tenant == "" {
			tenant = DefaultTenant
		}
		if err := audit.AppendEntry(ctx, AuditEntry{
			Timestamp: time.Now().UTC().Format(time.RFC3339), Action: "crypto_source.refresh",
			ActorType: actorType, ActorID: actor, ResourceType: "crypto_source", ResourceID: r.Source.ID,
			Outcome: outcome, ChangeSummary: string(summary), Tenant: tenant,
		}); err != nil {
			logging.Warnf("crypto source %s: audit append failed: %v", r.Source.ID, err)
		}
	}
}

// cryptoSweepInterval is how often the runner looks for due sources; each
// source keeps its own schedule.
const cryptoSweepInterval = time.Minute

// CryptoInventoryService is the crypto inventory the hub runs: the store, the
// refresh runner and the credential store sources draw on.
type CryptoInventoryService struct {
	Store      *cryptoinventory.Store
	Runner     *cryptoinventory.Runner
	creds      OutboundCredentialStore
	exceptions FindingExceptionStore
	identities FindingIdentityStore
	// accounts raises the findings of automation accounts (W43-11); nil
	// leaves only crypto asset findings.
	accounts accountFindingSource
}

// NewCryptoInventoryService opens the inventory and builds its runner. A nil
// service with a nil error cannot happen: no store means an error.
func NewCryptoInventoryService(audit AuditProvider) (*CryptoInventoryService, error) {
	store, err := newCryptoInventoryStoreFromEnv()
	if err != nil {
		return nil, err
	}
	if store == nil {
		return nil, errors.New("crypto inventory store is not available")
	}
	creds := newOutboundCredentialStoreFromEnv()
	ha := newHACoordinatorFromEnvLogged()
	runner := &cryptoinventory.Runner{
		Store: store,
		Collectors: map[string]cryptoinventory.Collector{
			cryptoinventory.ProviderAWS: cryptoaws.New(), cryptoinventory.ProviderAzure: cryptoazure.New(), cryptoinventory.ProviderGCP: cryptogcp.New(),
			cryptoinventory.ProviderVault: cryptovault.New(),
		},
		Resolve: cryptoCredentialResolver(creds),
		Report:  cryptoRefreshReport(audit),
	}
	if ha != nil {
		runner.Gate = func(ctx context.Context) bool {
			ok, err := ha.TryAcquire(ctx, haLockCryptoScheduler, 3*cryptoSweepInterval)
			if err != nil {
				logging.Warnf("crypto sources: ha lock check failed, skipping this sweep: %v", err)
			}
			return err == nil && ok
		}
	}
	svc := &CryptoInventoryService{Store: store, Runner: runner, creds: creds}
	// Findings still list without these: no first-seen date, no suppression.
	if svc.exceptions, err = newFindingExceptionStoreFromEnv(); err != nil {
		logging.Warnf("crypto findings: exception store unavailable: %v", err)
		svc.exceptions = nil
	}
	if svc.identities, err = newFindingIdentityStoreFromEnv(); err != nil {
		logging.Warnf("crypto findings: identity store unavailable: %v", err)
		svc.identities = nil
	}
	svc.accounts = newAccountFindingsFromEnv(creds)
	runner.Applied = svc.observeFindings
	return svc, nil
}

// Start syncs the from-environment sources and begins the sweep.
func (s *CryptoInventoryService) Start() {
	if err := syncEnvironmentCryptoSources(context.Background(), s.Store, time.Now()); err != nil {
		logging.Warnf("crypto sources: environment sync: %v", err)
	}
	s.Runner.Start(cryptoSweepInterval)
}

// Stop ends the sweep.
func (s *CryptoInventoryService) Stop() { s.Runner.Stop() }

// WithCryptoInventory gives the API the crypto inventory service.
func WithCryptoInventory(s *CryptoInventoryService) ServerOption {
	return func(c *ServerConfig) { c.crypto = s }
}
