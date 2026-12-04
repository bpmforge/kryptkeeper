// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"errors"

	"kryptkeeper/internal/cryptoact"
)

// Register adds the two AWS action types. rotate_now is not among them.
func Register(reg *cryptoact.Registry, f Factories, p Policy) error {
	if f.Write == nil || f.Read == nil {
		return ErrNotConfigured
	}
	e := newEnv(f, p)
	return errors.Join(reg.Register(EnableRotation{e}), reg.Register(DefaultEncryption{e}))
}
