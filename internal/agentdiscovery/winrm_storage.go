// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"context"
	"time"

	"kryptkeeper/internal/hostcrypto"
)

// W44-04 (D-363): BitLocker status over agentless WinRM. It runs the same
// fixed script the agent runs (hostcrypto.BitLockerScript, no hub value
// interpolated) in a PowerShell session of its own, so a failure here never
// touches the certificate scan. A non-administrator WinRM account gets the
// script's denied line and every volume reads unknown, never "not encrypted".

// winPSRunner is the part of WSManShell the storage read needs.
type winPSRunner interface {
	Run(ctx context.Context, command string, args ...string) (string, error)
}

// ReadAgentlessWinStorage runs the BitLocker script through sh and returns the
// report. Transport failures and malformed output are a failed report.
func ReadAgentlessWinStorage(ctx context.Context, sh winPSRunner) hostcrypto.Report {
	out, err := sh.Run(ctx, "powershell", "-NonInteractive", "-EncodedCommand", powerShellEncode(hostcrypto.BitLockerScript))
	var rep hostcrypto.Report
	if err != nil {
		rep = hostcrypto.Report{Status: hostcrypto.StatusFailed, Detail: "BitLocker command did not run"}
	} else if parsed, perr := hostcrypto.ParseBitLocker([]byte(out)); perr != nil {
		rep = hostcrypto.Report{Status: hostcrypto.StatusFailed, Detail: "BitLocker status could not be read"}
	} else {
		rep = parsed
	}
	rep.CollectedAt = time.Now().UTC().Format(time.RFC3339)
	return rep
}

// scanStorage attaches the report; it never adds to Errors.
func (s *AgentlessWinRMScanner) scanStorage(ctx context.Context, res *AgentlessScanResult) {
	rep := ReadAgentlessWinStorage(ctx, s.shell)
	res.Storage = &rep
}
