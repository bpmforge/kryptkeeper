// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package agentdiscovery

import (
	"context"
	"encoding/csv"
	"strings"
)

// W45-10 (D-358): the Windows privilege class. One read-only command,
// `whoami /groups /fo csv`, as in the preflight. The lab (W45-09) saw the
// Administrators line absent for every standard user and enabled, with a High
// integrity label, for an administrator. A UAC-filtered administrator carries
// the line as "deny only" with a Medium label.
const (
	WinPrivilegeAdmin   = "admin"
	WinPrivilegeLimited = "limited"

	sidAdministrators = "S-1-5-32-544"
)

// ParseWinPrivilegeClass classifies `whoami /groups /fo csv` output: admin when
// the Administrators group is present, not deny-only and the token is High or
// System integrity; limited otherwise. Empty means the output was not a group
// listing at all, so a failed probe never overwrites an earlier observation.
// The integrity SID is locale-independent; the deny-only text is English only,
// so the label is also required.
func ParseWinPrivilegeClass(out string) string {
	r := csv.NewReader(strings.NewReader(out))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rows, err := r.ReadAll()
	if err != nil {
		return ""
	}
	sawGroups, adminLine, denyOnly, elevated := false, false, false, false
	for _, f := range rows {
		if len(f) < 3 {
			continue
		}
		switch sid := strings.TrimSpace(f[2]); {
		case sid == sidAdministrators:
			adminLine = true
			if len(f) > 3 && strings.Contains(strings.ToLower(f[3]), "deny") {
				denyOnly = true
			}
			sawGroups = true
		case sid == sidHighIntegrity || sid == sidSystemIntegrity:
			elevated = true
			sawGroups = true
		case strings.HasPrefix(sid, "S-1-"):
			sawGroups = true
		}
	}
	switch {
	case !sawGroups:
		return ""
	case adminLine && !denyOnly && elevated:
		return WinPrivilegeAdmin
	}
	return WinPrivilegeLimited
}

// scanPrivilege records the class. A failed command leaves it empty; a limited
// token also withdraws what it could not read: the Service Control Manager is
// closed to it, so the W3SVC marker "absent" is "not readable", not a finding.
func (s *AgentlessWinRMScanner) scanPrivilege(ctx context.Context, res *AgentlessScanResult) {
	out, err := s.shell.Run(ctx, "whoami", "/groups", "/fo", "csv")
	if err != nil {
		return
	}
	res.PrivilegeClass = ParseWinPrivilegeClass(out)
	if res.PrivilegeClass == WinPrivilegeLimited && res.IISService == "absent" {
		res.IISService = ""
	}
}
