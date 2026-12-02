// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build !linux

package btposture

import "errors"

func newMgmt() (mgmt, error) {
	return nil, errors.New("bluetooth mgmt socket is only available on Linux")
}
