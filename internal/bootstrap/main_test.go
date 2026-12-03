// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"os"
	"testing"
)

// The suite's httptest upstreams listen on loopback, which production refuses.
func TestMain(m *testing.M) {
	// The scheduled-scan tests re-exec this binary as the scanner child.
	if len(os.Args) > 2 && os.Args[1] == codeScanChildMarker {
		os.Exit(codeScanChildMain(os.Args[2:]))
	}
	egressAllowLoopback = true
	os.Exit(m.Run())
}
