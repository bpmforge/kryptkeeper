// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"

	"kryptkeeper/internal/hostcrypto"
)

// collectDarwinStorage is not build-tagged so the storage collector compiles
// on every platform; CollectFileVault has its own non-darwin stub.
func collectDarwinStorage(ctx context.Context) hostcrypto.Report {
	return hostcrypto.CollectFileVault(ctx)
}
