// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"kryptkeeper/internal/cryptoinventory"
)

// WithActionRunsAPI mounts the run API on the server's mux. It is a server
// option so the routes are present exactly when the hub builds the acting
// queue; handlers.go needs no edit.
func WithActionRunsAPI(api *ActionRunsAPI) ServerOption {
	return func(c *ServerConfig) {
		if c.Mux != nil && api != nil {
			api.Register(c.Mux)
		}
	}
}

// ActionRollbackGrace reads the rollback grace period (D-384) from the
// config store, with the default on any error.
func ActionRollbackGrace(store ConfigStore) func(ctx context.Context) time.Duration {
	return func(ctx context.Context) time.Duration {
		l, _ := LoadActionLimits(ctx, store)
		return l.RollbackGrace
	}
}

// ActionObservationWindow reads the step-down observation window (D-384) from
// the config store, with the default on any error.
func ActionObservationWindow(store ConfigStore) func(ctx context.Context) time.Duration {
	return func(ctx context.Context) time.Duration {
		l, _ := LoadActionLimits(ctx, store)
		return l.ObservationWindow
	}
}

// ActionCredentials resolves the clients' credentials for the executors:
// the source row, its read credential (as the collectors resolve it) and its
// write credential (D-380). Secrets are returned only to the provider client
// factories in cmd/kryptkeeper; nothing here logs or serialises them.
type ActionCredentials struct {
	Sources *cryptoinventory.Store
	Creds   OutboundCredentialStore
	Write   *ActionWriteCredentials
	// Targets holds each source's default-encryption key and rotation period
	// (LoadActionTargets). Nil reads as nothing configured.
	Targets *ActionTargetStore
}

// NewActionCredentials wires the three stores over the hub database.
func NewActionCredentials(db *sql.DB, postgres bool, creds OutboundCredentialStore) *ActionCredentials {
	settings := NewActionSettingsStore(db, postgres)
	return &ActionCredentials{
		Sources: cryptoinventory.NewStore(db, postgres),
		Creds:   creds,
		Write:   &ActionWriteCredentials{Settings: settings, Creds: creds},
		Targets: &ActionTargetStore{Settings: settings},
	}
}

// NewActionCredentialsFromEnv uses the hub's credential store. It returns nil
// when the store is not configured (no passphrase), so the hub cannot act.
func NewActionCredentialsFromEnv(db *sql.DB, postgres bool) *ActionCredentials {
	creds := newOutboundCredentialStoreFromEnv()
	if creds == nil || db == nil {
		return nil
	}
	return NewActionCredentials(db, postgres, creds)
}

// Gate is the settings gate, for the run API and the runner.
func (c *ActionCredentials) Gate(ctx context.Context, tenant, sourceID string) (ActionAvailability, error) {
	return c.Write.Settings.Gate(ctx, tenant, sourceID)
}

// Source loads a source. An empty tenant looks the source up by id alone,
// which Verify needs because its signature carries no tenant; the source
// row's own tenant then governs the credential check.
func (c *ActionCredentials) Source(ctx context.Context, tenant, sourceID string) (cryptoinventory.Source, error) {
	scope := cryptoinventory.Scope{Tenant: cryptoTenant(tenant)} // the default tenant is stored as ''
	if tenant == "" {
		scope = cryptoinventory.Scope{All: true}
	}
	return c.Sources.GetSource(ctx, scope, sourceID)
}

// Read returns the source and its read credential, the way the collectors
// resolve it (tenant re-checked, empty object refused).
func (c *ActionCredentials) Read(ctx context.Context, tenant, sourceID string) (cryptoinventory.Source, cryptoinventory.Credentials, error) {
	src, err := c.Source(ctx, tenant, sourceID)
	if err != nil {
		return src, cryptoinventory.Credentials{}, err
	}
	creds, err := cryptoCredentialResolver(c.Creds)(ctx, src)
	return src, creds, err
}

// ErrActionWriteCredential is every write-credential failure to a caller;
// the cause (gate refusal, unknown reference, store error) is not echoed.
var ErrActionWriteCredential = errors.New("write credential is not available for this source")

// WriteCreds returns the source and its write credential parsed as a cloud
// credential, after the gate (kill switch, tenant, source, credential rules).
// The decrypted bytes are zeroed as soon as they are parsed. The strings in
// the parsed struct cannot be overwritten (Go strings are immutable), so the
// caller keeps the value in its own frame, builds the one client it needs and
// lets it go, and never stores it.
func (c *ActionCredentials) WriteCreds(ctx context.Context, tenant, sourceID string) (cryptoinventory.Source, cryptoinventory.Credentials, error) {
	src, err := c.Source(ctx, tenant, sourceID)
	if err != nil {
		return src, cryptoinventory.Credentials{}, ErrActionWriteCredential
	}
	wc, err := c.Write.ResolveWriteCredential(ctx, tenant, sourceID)
	if err != nil {
		return src, cryptoinventory.Credentials{}, ErrActionWriteCredential
	}
	var out cryptoinventory.Credentials
	jerr := json.Unmarshal(wc.Bytes(), &out)
	wc.Zero()
	if jerr != nil || out == (cryptoinventory.Credentials{}) {
		return src, cryptoinventory.Credentials{}, ErrActionWriteCredential
	}
	return src, out, nil
}
