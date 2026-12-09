// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

// Package stepdown is the step-down executor of 1.9 (W47-07, W47-08, D-341,
// D-356, D-357, D-384): it hands one Linux host from a broad (privileged)
// credential to a narrow account the stored privilege plan lists, verifies the
// narrow account on its own, switches the target's credential reference, and
// watches the first real renewal or deployment before the privileged copy is
// retired.
//
// Two action types live here:
//
//	access.stepdown.apply     class B. Steps: stage the narrow credential, create
//	                          the account, install the pinned helper, install its
//	                          key, install the helper sudoers line, grant the
//	                          POSIX ACLs, verify with the narrow account alone,
//	                          switch the credential reference. Every step has an
//	                          undo and every undo is safe to run when its step
//	                          never ran.
//	access.credential.retire  class B. Deletes Kryptkeeper's stored copy of the
//	                          privileged credential through the D-357 mechanism
//	                          after a verified step-down.
//
// Rules the code enforces and the tests prove:
//
//   - The plan is the stored, hashed privilege plan (D-356). The action plan
//     carries its SHA-256; Execute re-reads the snapshot by that hash and
//     refuses any difference. Only lines the plan lists are applied, and a line
//     is applied only if it has exactly the form the plan calculator renders:
//     no free-form command from a plan is ever run, and nothing changes file
//     ownership (a plan line that does is refused).
//   - The privileged session does the changes; the narrow account alone does
//     the verification.
//   - An account Kryptkeeper did not create is never created over, removed or
//     modified beyond the key line and grants the plan lists, and an undo
//     removes only what this run added.
//   - Kryptkeeper never contacts the source host to disable, lock or delete
//     the privileged account. Closing account.bootstrap_not_disabled is the
//     administrator's confirmation at the source.
//   - No secret is placed in a plan, an error, a log line or an audit record.
//
// The package does not import internal/bootstrap; the hub's stores reach it
// through the small interfaces below.
package stepdown

import (
	"context"
	"errors"
	"io"
	"time"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/privexec"
)

// Action types and defaults.
const (
	TypeApply  = "access.stepdown.apply"
	TypeRetire = "access.credential.retire"

	// DefaultObserveWindow is how long after the switch a host with no renewal
	// or deployment is reported as awaiting its first use. It does not end
	// observation.
	DefaultObserveWindow = 7 * 24 * time.Hour
	// DefaultScanFreshness is how old the host's last scan may be.
	DefaultScanFreshness = 7 * 24 * time.Hour
	// RetireRetention is how long the retired row is kept in the plan.
	RetireRetention = 30 * 24 * time.Hour

	// AccountMarker is the account comment that says Kryptkeeper created it.
	AccountMarker = "kryptkeeper-stepdown"

	maxACLs         = 8
	maxScanItems    = 40
	sudoersDir      = "/etc/sudoers.d"
	narrowIDPrefix  = "kk-sd-"
	classHelper     = privexec.ClassHelper
	linuxPlatform   = "linux"
	maxNameLen      = 32
	narrowRefLength = 16
)

// Errors. Messages never echo plan text, a path or a credential value.
var (
	ErrNotConfigured   = errors.New("step-down is not configured")
	ErrPlanNotFound    = errors.New("privilege plan not found")
	ErrPlanIntegrity   = errors.New("privilege plan failed its integrity check")
	ErrPlanSuperseded  = errors.New("a newer privilege plan exists; re-plan from it")
	ErrPlanChanged     = errors.New("the privilege plan lines differ from the approved action plan")
	ErrNotSupported    = errors.New("this host or plan is not supported for step-down")
	ErrUnsupportedLine = errors.New("the plan has a line the step-down executor does not run")
	ErrChown           = errors.New("the plan changes file ownership; step-down never does")
	ErrNotReady        = errors.New("the host is not ready for step-down")
	ErrSharedCred      = errors.New("the privileged credential is used by other targets")
	ErrForeignAccount  = errors.New("the account exists and Kryptkeeper did not create it")
	ErrVerifyFailed    = errors.New("narrow account verification failed")
	ErrNotVerified     = errors.New("no verified step-down covers this credential")
	ErrStillInUse      = errors.New("targets still use the credential")
	ErrNotFound        = errors.New("not found")
	ErrNothingToDo     = errors.New("nothing to do")
)

// Command is one plan line as the plan calculator rendered it.
type Command struct{ Purpose, Text string }

// HostPlan is the part of a stored privilege plan that concerns one host.
type HostPlan struct {
	TargetID            string
	TargetName          string
	Platform            string
	CurrentCredentialID string
	CurrentClass        string
	ProposedAccount     string
	ProposedClass       string
	NotLabProven        bool
	Commands            []Command
	// ItemPaths are the files the plan covers, for the verify scan.
	ItemPaths []string
}

// Snapshot is a stored plan snapshot read back and re-hashed.
type Snapshot struct {
	SHA256 string
	// Newest is true when no later snapshot of the tenant exists.
	Newest bool
	Host   HostPlan
}

// Plans reads stored privilege plans.
type Plans interface {
	// Latest returns the newest snapshot of the tenant that lists the host.
	Latest(ctx context.Context, tenant, targetID string) (Snapshot, error)
	// BySHA returns the snapshot with that hash after re-hashing it
	// (ErrPlanIntegrity on a mismatch), with the host's entry.
	BySHA(ctx context.Context, tenant, sha, targetID string) (Snapshot, error)
}

// Target is a managed target as step-down needs it.
type Target struct {
	ID, Name, Tenant string
	CredentialRef    string
	InstallMode      string
	Blocked          bool
	LastScanAt       time.Time
}

// Targets reads and moves a managed target's credential reference.
type Targets interface {
	Get(ctx context.Context, tenant, id string) (Target, error)
	// CredentialUsers lists the ids of the tenant's targets that reference ref.
	CredentialUsers(ctx context.Context, tenant, ref string) ([]string, error)
	SetCredentialRef(ctx context.Context, tenant, id, ref string) error
}

// CredMeta is a credential's metadata. It never carries a secret.
type CredMeta struct {
	ID, Tenant     string
	Local          bool // Kryptkeeper stores the secret itself
	Bootstrap      bool
	Privileged     bool
	BootstrapState string
}

// Credentials is Kryptkeeper's own outbound credential store, as step-down
// needs it. Nothing here returns a secret; the narrow key pair is generated and
// kept inside the implementation.
type Credentials interface {
	Meta(ctx context.Context, tenant, ref string) (CredMeta, error)
	// CreateNarrow creates the credential row id for the narrow account,
	// pinning the host key and port of privRef and using helper mode with the
	// pinned helper hash. It is a no-op when the row exists.
	CreateNarrow(ctx context.Context, tenant, id, name, privRef, account string) error
	// NarrowPublicKey is the authorized_keys line of the row's key.
	NarrowPublicKey(ctx context.Context, tenant, id string) (string, error)
	Delete(ctx context.Context, tenant, id string) error
	// Retire destroys Kryptkeeper's copy of the secret through the D-357
	// mechanism: the row stays, in state retired, and every target that still
	// uses it is Blocked. changed is false when it was already retired.
	Retire(ctx context.Context, tenant, ref string, now time.Time) (changed bool, err error)
}

// Session is a logged-in session on the host. Run, ReadFile and WriteFile act
// as whatever account the session was opened for.
type Session interface {
	privexec.Executor
	io.Closer
}

// Hosts opens sessions.
type Hosts interface {
	// Privileged opens the session of the target's current (privileged)
	// credential, elevated to root as that credential's settings say.
	Privileged(ctx context.Context, tenant, targetID string) (Session, error)
	// Narrow logs in with the credential row credRef and does no elevation:
	// verification runs sudo itself, so it tests what the account can do.
	Narrow(ctx context.Context, tenant, targetID, credRef string) (Session, error)
}

// Versions is the part of credversions the executor uses.
type Versions interface {
	RecordResult(ctx context.Context, tenant, ref string, result credversions.Result) error
	GetPolicy(ctx context.Context, tenant, ref string) (credversions.Policy, error)
}

// Audit receives one record per observed event. Detail never holds a secret.
type Audit func(ctx context.Context, tenant, action, resourceID, detail string)

func (a Audit) emit(ctx context.Context, tenant, action, resource, detail string) {
	if a != nil {
		a(ctx, tenant, action, resource, detail)
	}
}
