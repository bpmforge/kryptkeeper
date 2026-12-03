// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build windows

package hostcrypto

import (
	"bytes"
	"context"
	"os/exec"
	"syscall"
)

// CollectBitLocker reads BitLocker status for every encryptable volume. The
// agent service runs as LocalSystem, which is an administrator for WMI.
func CollectBitLocker(ctx context.Context) Report {
	return collectBitLocker(ctx, func(ctx context.Context, args ...string) ([]byte, error) {
		cmd := exec.CommandContext(ctx, "powershell.exe", args...)
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		var out bytes.Buffer
		cmd.Stdout = &out
		err := cmd.Run()
		return out.Bytes(), err
	})
}
