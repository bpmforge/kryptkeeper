// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build !windows

package hostcrypto

import (
	"context"
	"time"
)

// CollectBitLocker is the default-build stub: BitLocker is read through WMI,
// which exists on Windows only.
func CollectBitLocker(context.Context) Report {
	return Report{Status: StatusUnsupported, Detail: bitLockerWindowsOnly, CollectedAt: time.Now().UTC().Format(time.RFC3339)}
}
