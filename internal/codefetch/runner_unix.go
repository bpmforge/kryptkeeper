// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package codefetch

import (
	"os/exec"
	"syscall"
)

// confine puts the child in its own process group and, on timeout, kills the
// whole group so a scanner helper cannot outlive the job.
func confine(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
