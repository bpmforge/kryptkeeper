// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build !darwin

package hostcrypto

import (
	"context"
	"time"
)

// CollectFileVault is the default-build stub: FileVault exists on macOS only.
func CollectFileVault(context.Context) Report {
	return Report{Status: StatusUnsupported, Detail: fvDetailMacOnly, CollectedAt: time.Now().UTC().Format(time.RFC3339)}
}
