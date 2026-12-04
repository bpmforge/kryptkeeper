// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode"
)

const (
	maxSteps    = 16
	maxStrLen   = 200
	maxMapItems = 32
	// TimeFormat is the fixed-width UTC text used for every stored time.
	TimeFormat = "2006-01-02T15:04:05.000Z"
)

// Resource is the single thing a plan acts on.
type Resource struct {
	SourceID string `json:"source_id"`
	Kind     string `json:"kind"`
	ID       string `json:"id"`
}

// PlannedStep is one API call, the state it expects to find and the state it
// expects to leave. Params, Precondition and Expect hold identifiers and
// short state values only.
type PlannedStep struct {
	N            int               `json:"n"`
	Call         string            `json:"call"`
	Target       string            `json:"target"`
	Params       map[string]string `json:"params,omitempty"`
	Precondition map[string]string `json:"precondition,omitempty"`
	Expect       map[string]string `json:"expect,omitempty"`
}

// Plan is the frozen dry run an approver approves: exact calls, the state
// read just now, the expected state after, and the undo.
type Plan struct {
	ActionType  string            `json:"action_type"`
	Class       Class             `json:"class"`
	Resource    Resource          `json:"resource"`
	Before      map[string]string `json:"before"`
	After       map[string]string `json:"after"`
	Steps       []PlannedStep     `json:"steps"`
	Undo        []PlannedStep     `json:"undo"`
	RetainUntil string            `json:"retain_until,omitempty"` // class B: when the old object may go
	PlannedAt   string            `json:"planned_at"`
}

// Marshal returns the canonical JSON of the plan: struct field order is fixed
// and map keys are sorted, so equal plans give equal bytes.
func (p Plan) Marshal() ([]byte, error) { return json.Marshal(p) }

// HashBytes is the plan hash of stored plan JSON: lower-case hex SHA-256.
func HashBytes(planJSON []byte) string {
	sum := sha256.Sum256(planJSON)
	return hex.EncodeToString(sum[:])
}

// Hash is the plan hash an approver sees and the approve call must carry.
func (p Plan) Hash() (string, error) {
	b, err := p.Marshal()
	if err != nil {
		return "", err
	}
	return HashBytes(b), nil
}

func invalidPlan(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalidPlan, fmt.Sprintf(format, args...))
}

// secretKeyParts are fragments no plan map key may contain.
var secretKeyParts = []string{"secret", "password", "passwd", "token", "private", "material", "credential_value", "api_key", "apikey"}

func checkMap(where string, m map[string]string) error {
	if len(m) > maxMapItems {
		return invalidPlan("%s has too many entries", where)
	}
	for k, v := range m {
		lk := strings.ToLower(k)
		for _, bad := range secretKeyParts {
			if strings.Contains(lk, bad) {
				return invalidPlan("%s has a key that could hold a secret", where)
			}
		}
		if err := checkStr(where, k); err != nil {
			return err
		}
		if err := checkStr(where, v); err != nil {
			return err
		}
	}
	return nil
}

func checkStr(where, s string) error {
	if len(s) > maxStrLen {
		return invalidPlan("%s has a value over %d bytes", where, maxStrLen)
	}
	if strings.Contains(s, "-----BEGIN") {
		return invalidPlan("%s has PEM text", where)
	}
	// A control or invisible formatting character (a newline for log
	// injection, a bidi override to disguise an identifier to the approver)
	// has no place in an identifier or a short state value (W46-14).
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return invalidPlan("%s has a control character", where)
		}
	}
	return nil
}

// checkIdent is checkStr for a resource identifier, which a provider client
// may place in a URL path: a ".." segment is refused as well.
func checkIdent(where, s string) error {
	if err := checkStr(where, s); err != nil {
		return err
	}
	for _, seg := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == ".." {
			return invalidPlan("%s has a path traversal segment", where)
		}
	}
	return nil
}

func checkSteps(where string, steps []PlannedStep, res Resource) error {
	if len(steps) == 0 || len(steps) > maxSteps {
		return invalidPlan("%s needs 1 to %d steps", where, maxSteps)
	}
	for i, s := range steps {
		if s.N != i+1 {
			return invalidPlan("%s step numbers must run 1..n", where)
		}
		if s.Call == "" {
			return invalidPlan("%s step %d has no call", where, s.N)
		}
		if s.Target != res.ID {
			return invalidPlan("%s step %d targets a second resource", where, s.N)
		}
		if err := checkStr(where, s.Call); err != nil {
			return err
		}
		if err := checkIdent(where, s.Target); err != nil {
			return err
		}
		for _, m := range []map[string]string{s.Params, s.Precondition, s.Expect} {
			if err := checkMap(where, m); err != nil {
				return err
			}
		}
	}
	return nil
}

// Validate refuses a plan that names more than one resource, declares class C,
// has no undo, or could carry key material. It is called at registration of a
// plan in the store and by every Plan implementation's tests.
func (p Plan) Validate() error {
	if p.ActionType == "" {
		return invalidPlan("action type is empty")
	}
	if p.Class == ClassC {
		return ErrIrreversible
	}
	if p.Class != ClassA && p.Class != ClassB {
		return invalidPlan("class must be A or B")
	}
	if p.Resource.SourceID == "" || p.Resource.Kind == "" || p.Resource.ID == "" {
		return invalidPlan("exactly one resource with source, kind and id is required")
	}
	for _, s := range []string{p.ActionType, p.Resource.SourceID, p.Resource.Kind, p.Resource.ID} {
		if err := checkIdent("plan", s); err != nil {
			return err
		}
	}
	if err := checkMap("before", p.Before); err != nil {
		return err
	}
	if err := checkMap("after", p.After); err != nil {
		return err
	}
	if err := checkSteps("steps", p.Steps, p.Resource); err != nil {
		return err
	}
	if err := checkSteps("undo", p.Undo, p.Resource); err != nil {
		return err
	}
	if p.Class == ClassB {
		if _, err := time.Parse(TimeFormat, p.RetainUntil); err != nil {
			return invalidPlan("class B needs retain_until")
		}
	}
	if _, err := time.Parse(TimeFormat, p.PlannedAt); err != nil {
		return invalidPlan("planned_at is not a fixed-width UTC time")
	}
	return nil
}
