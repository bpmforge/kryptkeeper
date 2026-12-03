// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// W18-11: say at credential-entry time what a Windows credential can do,
// instead of at install time after a renewal has already been issued.
// Nothing here mutates the host: the only command run is `whoami /groups`.

// Preflight levels, ordered by how far the credential gets.
const (
	PreflightUnreachable     = "unreachable"     // TLS/transport: no answer to classify
	PreflightUnauthenticated = "unauthenticated" // 401: wrong password OR account not admitted by the RootSDDL
	PreflightNoShell         = "no_shell"        // admitted, but may not create a shell
	PreflightDiscover        = "discover"        // shell works; token is not elevated
	PreflightInstall         = "install"         // shell works with an elevated token
)

// WinRMPreflight is the operator-facing verdict.
type WinRMPreflight struct {
	Level       string `json:"level"`
	CanDiscover bool   `json:"can_discover"`
	CanInstall  bool   `json:"can_install"`
	Detail      string `json:"detail"`
	// ErrorClass is WinRMAccessDenied when the listener refused the shell.
	ErrorClass string `json:"error_class,omitempty"`
}

// WinRMAccessDenied is the error class of a refused shell (W45-10, D-374).
const WinRMAccessDenied = "WINRM_ACCESS_DENIED"

// Fix steps from the W45-09 lab record (docs/release/LIVE_RESULTS_WINRM_NONADMIN_v1.7.md).
// Neither carries a credential or host value.
const (
	fixAuthRefused = "the account is not in Remote Management Users or is not authorised by the WinRM service RootSDDL " +
		"(a wrong password looks the same on the wire); see docs/ops/WINRM_ENABLEMENT.md"
	fixShellRefused = "the account is in Remote Management Users but the WinRM service RootSDDL does not admit the account or its group; " +
		"see docs/ops/WINRM_ENABLEMENT.md"
)

// AccessDeniedFix reports whether err is a refused WinRM shell (HTTP 401 at
// authentication, or HTTP 500 with WSManFault code 5 on Create) and the step
// that fixes it.
func AccessDeniedFix(err error) (string, bool) {
	var we *WinRMError
	if !errors.As(err, &we) {
		return "", false
	}
	switch {
	case we.Status == http.StatusUnauthorized:
		return fixAuthRefused, true
	case we.ShellDenied():
		return fixShellRefused, true
	}
	return "", false
}

// accessDeniedMessage is the operator-facing line for a refused shell; the
// transport error text is deliberately left out.
func accessDeniedMessage(err error) (string, bool) {
	fix, ok := AccessDeniedFix(err)
	if !ok {
		return "", false
	}
	var we *WinRMError
	errors.As(err, &we) // AccessDeniedFix returned ok, so this matches
	return fmt.Sprintf("%s (HTTP %d): %s", WinRMAccessDenied, we.Status, fix), true
}

// Integrity-label SIDs are stable across every Windows locale; the
// "Group used for deny only" attribute text that would otherwise reveal a
// UAC-filtered administrator is not. A network logon of a local
// administrator carries a Medium token unless LocalAccountTokenFilterPolicy
// is set, and that filtered token is exactly what the install would run
// with -- so the label, not group membership, is the honest signal.
const (
	sidHighIntegrity   = "S-1-16-12288"
	sidSystemIntegrity = "S-1-16-16384"
)

// PreflightWinRM classifies what cfg's credential can do on the host. A
// nil client means production trust (cfg.RootCAs), as in NewWSManShell.
func PreflightWinRM(ctx context.Context, cfg WinRMConfig, client *http.Client) WinRMPreflight {
	out, err := NewWSManShell(cfg, client).Run(ctx, "whoami", "/groups", "/fo", "csv")
	if err != nil {
		var we *WinRMError
		switch {
		case errors.As(err, &we) && we.Status == http.StatusUnauthorized:
			return WinRMPreflight{Level: PreflightUnauthenticated, ErrorClass: WinRMAccessDenied, Detail: "the listener refused the credential: either the password is wrong, " +
				"or it is right and the account is not permitted to use WinRM (add it to Remote Management Users and make sure " +
				"the service RootSDDL admits the account or its group -- Windows client editions omit it). The wire cannot tell these apart; " +
				"the host's Security log (event 4624 vs 4625) can"}
		case errors.As(err, &we) && we.ShellDenied():
			return WinRMPreflight{Level: PreflightNoShell, ErrorClass: WinRMAccessDenied, Detail: "the credential authenticated and may use WinRM, but the account may not open a remote shell" + we.Detail}
		default:
			return WinRMPreflight{Level: PreflightUnreachable, Detail: err.Error()}
		}
	}
	if strings.Contains(out, sidHighIntegrity) || strings.Contains(out, sidSystemIntegrity) {
		return WinRMPreflight{Level: PreflightInstall, CanDiscover: true, CanInstall: true,
			Detail: "the session runs with an elevated token: discovery_mode=winrm and install_mode=iis are both available"}
	}
	return WinRMPreflight{Level: PreflightDiscover, CanDiscover: true,
		Detail: "the session runs with a standard (Medium integrity) token: discovery_mode=winrm works, install_mode=iis will fail " +
			"writing to ProgramData and the LocalMachine store. Use a local Administrator for installs (a local admin over a " +
			"network logon is still filtered to Medium unless LocalAccountTokenFilterPolicy=1)"}
}
