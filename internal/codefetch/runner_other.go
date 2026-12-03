// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build !unix

package codefetch

import "os/exec"

// confine has no process groups to use here: the default CommandContext kill
// ends the child itself, which is all the hub supports on this platform.
func confine(cmd *exec.Cmd) {
	cmd.Cancel = func() error { return cmd.Process.Kill() }
}
