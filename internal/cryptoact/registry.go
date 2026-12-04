// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package cryptoact

import (
	"fmt"
	"sort"
	"sync"
)

// Registry holds the action types, keyed by Type().
type Registry struct {
	mu sync.RWMutex
	m  map[string]Action
}

func NewRegistry() *Registry { return &Registry{m: map[string]Action{}} }

// Register adds a type. It refuses an empty or duplicate type and any class
// but A and B, so a class C action cannot be reached at all.
func (r *Registry) Register(a Action) error {
	t := a.Type()
	if t == "" {
		return fmt.Errorf("%w: empty type", ErrInvalidAction)
	}
	switch a.Class() {
	case ClassA, ClassB:
	case ClassC:
		return fmt.Errorf("%w: %s", ErrIrreversible, t)
	default:
		return fmt.Errorf("%w: %s declares no reversibility class", ErrInvalidAction, t)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, dup := r.m[t]; dup {
		return fmt.Errorf("%w: %s", ErrDuplicateType, t)
	}
	r.m[t] = a
	return nil
}

// Get returns the action for a type.
func (r *Registry) Get(t string) (Action, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	a, ok := r.m[t]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownType, t)
	}
	return a, nil
}

// Types lists the registered types in order.
func (r *Registry) Types() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.m))
	for t := range r.m {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}
