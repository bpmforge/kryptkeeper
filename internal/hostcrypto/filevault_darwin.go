// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build darwin

package hostcrypto

import (
	"bytes"
	"context"
	"os/exec"
	"runtime"
)

// fvCommands pins the absolute path of each command so a PATH entry the agent
// inherited cannot substitute another binary. Anything not listed is refused.
var fvCommands = map[string]string{
	"fdesetup": "/usr/bin/fdesetup",
	"diskutil": "/usr/sbin/diskutil",
}

// CollectFileVault reads FileVault and APFS state for the agent. Both
// commands are unprivileged.
func CollectFileVault(ctx context.Context) Report {
	return collectFileVault(ctx, runFV, runtime.GOARCH == "arm64")
}

func runFV(ctx context.Context, name string, args ...string) ([]byte, error) {
	path, ok := fvCommands[name]
	if !ok {
		return nil, exec.ErrNotFound
	}
	ctx, cancel := context.WithTimeout(ctx, fvCommandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"LC_ALL=C"}
	var out bytes.Buffer
	cmd.Stdout = &fvLimit{w: &out, left: fvMaxOutput}
	if err := cmd.Run(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// fvLimit stops a runaway command from filling memory: past the cap the
// write fails, which fails the command.
type fvLimit struct {
	w    *bytes.Buffer
	left int
}

func (l *fvLimit) Write(p []byte) (int, error) {
	if len(p) > l.left {
		return 0, errFVOutputTooLarge
	}
	l.left -= len(p)
	return l.w.Write(p)
}
