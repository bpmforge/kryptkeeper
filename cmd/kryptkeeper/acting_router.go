// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"fmt"
	"sort"

	"kryptkeeper/internal/cryptoact"
)

// The three providers register the same action type names, and a Registry
// refuses a duplicate. Each provider therefore gets its own registry, and the
// hub's registry holds one router per type that sends a call to the registry
// of the provider the plan's source belongs to. A source of a provider with
// no registered action gets ErrUnknownType, so nothing is guessed.

// sourceProviderFunc names the provider of a source. An empty tenant looks the
// source up by id alone (Verify has no tenant).
type sourceProviderFunc func(ctx context.Context, tenant, sourceID string) (string, error)

type providerRouter struct {
	typ        string
	class      cryptoact.Class
	providerOf sourceProviderFunc
	by         map[string]*cryptoact.Registry
}

func (r *providerRouter) Type() string           { return r.typ }
func (r *providerRouter) Class() cryptoact.Class { return r.class }

func (r *providerRouter) pick(ctx context.Context, tenant, sourceID string) (cryptoact.Action, error) {
	prov, err := r.providerOf(ctx, tenant, sourceID)
	if err != nil {
		return nil, fmt.Errorf("%w: source", cryptoact.ErrUnknownType)
	}
	reg, ok := r.by[prov]
	if !ok {
		return nil, fmt.Errorf("%w: %s on provider %s", cryptoact.ErrUnknownType, r.typ, prov)
	}
	return reg.Get(r.typ)
}

func (r *providerRouter) Plan(ctx context.Context, req cryptoact.PlanRequest) (cryptoact.Plan, error) {
	a, err := r.pick(ctx, req.Tenant, req.SourceID)
	if err != nil {
		return cryptoact.Plan{}, err
	}
	return a.Plan(ctx, req)
}

func (r *providerRouter) Execute(ctx context.Context, in cryptoact.StepInput) error {
	a, err := r.pick(ctx, in.Tenant, in.Plan.Resource.SourceID)
	if err != nil {
		return err
	}
	return a.Execute(ctx, in)
}

func (r *providerRouter) Verify(ctx context.Context, plan cryptoact.Plan) (cryptoact.VerifyResult, error) {
	a, err := r.pick(ctx, "", plan.Resource.SourceID)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	return a.Verify(ctx, plan)
}

func (r *providerRouter) Undo(ctx context.Context, in cryptoact.StepInput) error {
	a, err := r.pick(ctx, in.Tenant, in.Plan.Resource.SourceID)
	if err != nil {
		return err
	}
	return a.Undo(ctx, in)
}

// buildRoutedRegistry registers one router per action type found in any
// provider registry. Providers that declare a different class for one type
// are refused rather than reconciled.
func buildRoutedRegistry(by map[string]*cryptoact.Registry, providerOf sourceProviderFunc) (*cryptoact.Registry, error) {
	classes := map[string]cryptoact.Class{}
	for prov, reg := range by {
		for _, t := range reg.Types() {
			a, err := reg.Get(t)
			if err != nil {
				return nil, err
			}
			if c, seen := classes[t]; seen && c != a.Class() {
				return nil, fmt.Errorf("provider %s declares another class for %s", prov, t)
			}
			classes[t] = a.Class()
		}
	}
	types := make([]string, 0, len(classes))
	for t := range classes {
		types = append(types, t)
	}
	sort.Strings(types)
	out := cryptoact.NewRegistry()
	for _, t := range types {
		if err := out.Register(&providerRouter{typ: t, class: classes[t], providerOf: providerOf, by: by}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// previewer is implemented by executors that ship Preview (D-380): they have
// only recorded-response proof, not a run on a real account.
type previewer interface{ Preview() bool }

// PreviewFor reports whether the executor this type would use for the source
// is Preview. The API shows the label from it.
func (r *providerRouter) PreviewFor(ctx context.Context, tenant, sourceID string) (bool, error) {
	a, err := r.pick(ctx, tenant, sourceID)
	if err != nil {
		return false, err
	}
	p, ok := a.(previewer)
	return ok && p.Preview(), nil
}

// PreviewPlan is PreviewFor for cryptoact.IsPreview; a source that does not
// route has no executor to label.
func (r *providerRouter) PreviewPlan(ctx context.Context, tenant string, p cryptoact.Plan) bool {
	preview, err := r.PreviewFor(ctx, tenant, p.Resource.SourceID)
	return err == nil && preview
}

// actionPreview looks up the routed type in reg and reports its Preview label
// for one source. A type or source that does not route is an error.
func actionPreview(ctx context.Context, reg *cryptoact.Registry, actionType, tenant, sourceID string) (bool, error) {
	a, err := reg.Get(actionType)
	if err != nil {
		return false, err
	}
	r, ok := a.(*providerRouter)
	if !ok {
		return false, fmt.Errorf("%w: %s is not routed", cryptoact.ErrUnknownType, actionType)
	}
	return r.PreviewFor(ctx, tenant, sourceID)
}
