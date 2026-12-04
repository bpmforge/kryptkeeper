// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"kryptkeeper/internal/cryptoact"
)

// W46-03 (D-380): a source's write credential. It is a different stored
// credential from the read credential, in the same tenant, resolved per run
// and never written to a plan, run, log or audit row. The source row holds
// only the reference (an id). No method here returns a credential value to an
// API; ResolveWriteCredential returns a WriteCredential that redacts itself in
// every formatting and JSON path.

var (
	// ErrWriteCredentialSameAsRead: the reference equals the source's read credential.
	ErrWriteCredentialSameAsRead = errors.New("the write credential must differ from the read credential")
	// ErrWriteCredentialUnknown covers a reference that does not exist and one
	// that belongs to another tenant, so the answer does not reveal which.
	ErrWriteCredentialUnknown = errors.New("unknown write credential reference")
)

const redacted = "[redacted]"

// WriteCredential holds a resolved write credential for the length of one
// run. It never prints, marshals or logs its content; only Bytes returns it.
type WriteCredential struct{ b []byte }

// Bytes is the secret, for the executor's client only.
func (c WriteCredential) Bytes() []byte { return c.b }

func (WriteCredential) String() string               { return redacted }
func (WriteCredential) GoString() string             { return redacted }
func (WriteCredential) Format(f fmt.State, _ rune)   { _, _ = f.Write([]byte(redacted)) }
func (WriteCredential) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }
func (WriteCredential) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// Zero overwrites the held bytes; the executor calls it when a run ends.
func (c WriteCredential) Zero() { clear(c.b) }

// ActionSourceView is what an API may show about a source's acting state.
type ActionSourceView struct {
	SourceID           string `json:"source_id"`
	ActEnabled         bool   `json:"act_enabled"`
	HasWriteCredential bool   `json:"has_write_credential"`
	// WriteCredentialID is the stored credential's id, a name and not a secret.
	WriteCredentialID string `json:"write_credential_id,omitempty"`
}

// ActionWriteCredentials attaches, clears and resolves write credentials.
type ActionWriteCredentials struct {
	Settings *ActionSettingsStore
	Creds    OutboundCredentialStore
}

// View shows a source's acting state for an API answer.
func (a *ActionWriteCredentials) View(ctx context.Context, tenant, sourceID string) (ActionSourceView, error) {
	st, err := a.Settings.Source(ctx, tenant, sourceID)
	if err != nil {
		return ActionSourceView{}, err
	}
	return ActionSourceView{SourceID: sourceID, ActEnabled: st.Enabled, HasWriteCredential: st.WriteRef != "", WriteCredentialID: st.WriteRef}, nil
}

// checkRef enforces the two rules of D-380 against the source and tenant.
func (a *ActionWriteCredentials) checkRef(ctx context.Context, st ActionSourceState, ref string) error {
	if ref == st.ReadRef {
		return ErrWriteCredentialSameAsRead
	}
	meta, err := a.Creds.Get(ctx, ref)
	if err != nil {
		if errors.Is(err, errOutboundCredentialNotFound) {
			return ErrWriteCredentialUnknown
		}
		return err
	}
	if actionTenant(meta.Tenant) != st.Tenant {
		return ErrWriteCredentialUnknown
	}
	return nil
}

// Attach sets a source's write credential reference. It refuses the read
// credential and a reference from another tenant, and leaves the source's
// switch as it was.
func (a *ActionWriteCredentials) Attach(ctx context.Context, tenant, sourceID, ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return ErrWriteCredentialUnknown
	}
	st, err := a.Settings.Source(ctx, tenant, sourceID)
	if err != nil {
		return err
	}
	if err := a.checkRef(ctx, st, ref); err != nil {
		return err
	}
	return a.Settings.setWriteRef(ctx, tenant, sourceID, ref)
}

// Detach removes the write credential and turns the source's switch off.
func (a *ActionWriteCredentials) Detach(ctx context.Context, tenant, sourceID string) error {
	return a.Settings.setWriteRef(ctx, tenant, sourceID, "")
}

// ResolveWriteCredential is the per-run fetch. It runs the gate first, so the
// kill switch, tenant and source switches apply (except for the undo steps of
// a started run, see resolveForRollback), then re-checks the two
// credential rules (a reference changed in the database after Attach is
// still refused) and decrypts. Internal callers only: never serialise,
// log or audit the result.
func (a *ActionWriteCredentials) ResolveWriteCredential(ctx context.Context, tenant, sourceID string) (WriteCredential, error) {
	if cryptoact.IsRollback(ctx) {
		return a.resolveForRollback(ctx, tenant, sourceID)
	}
	av, err := a.Settings.Gate(ctx, tenant, sourceID)
	if err != nil {
		return WriteCredential{}, err
	}
	if !av.Allowed {
		return WriteCredential{}, fmt.Errorf("actions not available: %s", av.Reason)
	}
	return a.resolveAttached(ctx, tenant, sourceID)
}

// resolveForRollback serves the undo steps of a run that already started
// (lead decision, W46 integration): the kill switch, tenant switch and source
// switch do not stop it, but the credential must still be attached. Detaching
// the credential is the operator's way to cut a rollback off. The credential
// rules (not the read credential, same tenant) still apply.
func (a *ActionWriteCredentials) resolveForRollback(ctx context.Context, tenant, sourceID string) (WriteCredential, error) {
	return a.resolveAttached(ctx, tenant, sourceID)
}

func (a *ActionWriteCredentials) resolveAttached(ctx context.Context, tenant, sourceID string) (WriteCredential, error) {
	st, err := a.Settings.Source(ctx, tenant, sourceID)
	if err != nil {
		return WriteCredential{}, err
	}
	if st.WriteRef == "" {
		return WriteCredential{}, fmt.Errorf("actions not available: %s", ActionNoWriteCredential)
	}
	if err := a.checkRef(ctx, st, st.WriteRef); err != nil {
		return WriteCredential{}, err
	}
	b, err := a.Creds.Resolve(ctx, st.WriteRef)
	if err != nil {
		// Do not wrap err: a store error must not carry anything beyond its class.
		return WriteCredential{}, errors.New("write credential could not be resolved")
	}
	return WriteCredential{b: b}, nil
}

// WriteAccessState is the result of "Test write access" (W46-01 section 7).
type WriteAccessState string

const (
	// WriteAccessMatches: every needed permission is present and nothing wider is.
	WriteAccessMatches WriteAccessState = "matches"
	// WriteAccessWider: the attached policy grants more than the published one.
	WriteAccessWider WriteAccessState = "wider"
	// WriteAccessCannotTell: the policy could not be read or evaluated.
	WriteAccessCannotTell WriteAccessState = "cannot_tell"
)

// WriteAccessResult never carries a credential value, only permission names.
type WriteAccessResult struct {
	State WriteAccessState `json:"state"`
	// Extra lists permissions beyond the published policy (state wider).
	Extra []string `json:"extra,omitempty"`
	// Missing lists published permissions the identity lacks; an action
	// using one would fail with access_denied. Reported with any state but
	// cannot_tell.
	Missing []string `json:"missing,omitempty"`
	// Reason says why the check cannot tell, and what to grant the read
	// credential to improve it.
	Reason string `json:"reason,omitempty"`
}

// AttachedPolicy is what a provider probe learned about the write identity.
// Known is false when the policy could not be read in full (a legacy access
// policy model, a denied read, an inherited binding not visible).
type AttachedPolicy struct {
	Known       bool
	Permissions []string
	Reason      string
}

// PublishedWritePolicy is the narrowest policy the documentation publishes
// for a provider (W46-01): Required permissions every acting source needs,
// Optional ones allowed for the types a source enables. Anything else is wider.
type PublishedWritePolicy struct {
	Required []string
	Optional []string
}

// publishedWritePolicies follows W46-01. Names marked unconfirmed there
// (Azure data actions, Vault capability names) are settled by the lab check
// before W46-07/08 ship; changing a string here is a one-line edit.
var publishedWritePolicies = map[string]PublishedWritePolicy{
	"aws": {
		Required: []string{
			"kms:EnableKeyRotation", "kms:DisableKeyRotation", "kms:GetKeyRotationStatus",
			"s3:PutEncryptionConfiguration", "s3:GetEncryptionConfiguration",
		},
		Optional: []string{"kms:RotateKeyOnDemand", "kms:ListKeyRotations"},
	},
	"azure": {
		Required: []string{
			"Microsoft.KeyVault/vaults/keys/read",
			"Microsoft.KeyVault/vaults/keys/getrotationpolicy/action",
			"Microsoft.KeyVault/vaults/keys/setrotationpolicy/action",
		},
		Optional: []string{"Microsoft.KeyVault/vaults/keys/rotate/action"},
	},
	"gcp": {
		Required: []string{"cloudkms.cryptoKeys.get", "cloudkms.cryptoKeys.update", "storage.buckets.get", "storage.buckets.update"},
		Optional: []string{"cloudkms.cryptoKeyVersions.create"},
	},
	"vault": {
		Required: []string{"transit/keys/<name>:read", "transit/keys/<name>/rotate:update"},
	},
}

// PublishedWritePolicyFor returns a copy of the published policy for a provider.
func PublishedWritePolicyFor(provider string) (PublishedWritePolicy, bool) {
	p, ok := publishedWritePolicies[provider]
	return PublishedWritePolicy{Required: slices.Clone(p.Required), Optional: slices.Clone(p.Optional)}, ok
}

// EvaluateWriteAccess compares an attached policy with the published one.
// Matching is by exact permission name (case-insensitive): a wildcard such as
// "kms:*" is not in the published list and so is wider. An unknown provider
// or an unreadable policy is cannot_tell, never matches.
func EvaluateWriteAccess(provider string, attached AttachedPolicy) WriteAccessResult {
	pub, ok := publishedWritePolicies[provider]
	if !ok {
		return WriteAccessResult{State: WriteAccessCannotTell, Reason: "no published write policy for this provider"}
	}
	if !attached.Known {
		reason := attached.Reason
		if reason == "" {
			reason = "the attached policy could not be read"
		}
		return WriteAccessResult{State: WriteAccessCannotTell, Reason: reason}
	}
	allowed := map[string]bool{}
	for _, p := range pub.Required {
		allowed[strings.ToLower(p)] = true
	}
	for _, p := range pub.Optional {
		allowed[strings.ToLower(p)] = true
	}
	have := map[string]bool{}
	var extra []string
	for _, p := range attached.Permissions {
		k := strings.ToLower(strings.TrimSpace(p))
		have[k] = true
		if !allowed[k] && !slices.Contains(extra, p) {
			extra = append(extra, p)
		}
	}
	var missing []string
	for _, p := range pub.Required {
		if !have[strings.ToLower(p)] {
			missing = append(missing, p)
		}
	}
	slices.Sort(extra)
	res := WriteAccessResult{Extra: extra, Missing: missing}
	if len(extra) > 0 {
		res.State = WriteAccessWider
	} else {
		res.State = WriteAccessMatches
	}
	return res
}

// WriteAccessProbe reads the policy attached to a write identity. It never
// performs a write. Provider probes ship with their executors (W46-06..08).
type WriteAccessProbe interface {
	AttachedPolicy(ctx context.Context, provider string, cred WriteCredential) (AttachedPolicy, error)
}

// TestWriteAccess resolves the source's write credential (so the gate and
// the credential rules apply) and compares what the probe reports. A probe
// error is cannot_tell with a fixed reason: the error text is not copied.
func (a *ActionWriteCredentials) TestWriteAccess(ctx context.Context, probe WriteAccessProbe, tenant, sourceID string) (WriteAccessResult, error) {
	st, err := a.Settings.Source(ctx, tenant, sourceID)
	if err != nil {
		return WriteAccessResult{}, err
	}
	if st.WriteRef == "" {
		return WriteAccessResult{State: WriteAccessCannotTell, Reason: "the source has no write credential"}, nil
	}
	if probe == nil {
		return WriteAccessResult{State: WriteAccessCannotTell, Reason: "no probe for this provider"}, nil
	}
	// The test must work before the source is switched on, so it resolves
	// through the credential rules without the act_enabled gate, but the
	// kill switch still applies.
	if ActionsKilled() {
		return WriteAccessResult{State: WriteAccessCannotTell, Reason: ActionsDisabledEnv + " is set"}, nil
	}
	if err := a.checkRef(ctx, st, st.WriteRef); err != nil {
		return WriteAccessResult{}, err
	}
	b, err := a.Creds.Resolve(ctx, st.WriteRef)
	if err != nil {
		return WriteAccessResult{State: WriteAccessCannotTell, Reason: "the write credential could not be resolved"}, nil
	}
	cred := WriteCredential{b: b}
	defer cred.Zero()
	pol, err := probe.AttachedPolicy(ctx, st.Provider, cred)
	if err != nil {
		return WriteAccessResult{State: WriteAccessCannotTell, Reason: "the provider did not answer the policy read"}, nil
	}
	return EvaluateWriteAccess(st.Provider, pol), nil
}
