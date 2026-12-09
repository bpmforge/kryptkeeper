// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package stepdown

import (
	"context"
	"fmt"

	"kryptkeeper/internal/privexec"
)

// verifyNarrow proves the narrow account works with nothing else: it logs in
// with the narrow credential alone, checks the privilege class the plan
// expects, scans the files the plan covers through the helper and runs the
// helper's config-test. It never reloads a service. Errors carry the step that
// failed and a count, never a path or output.
func (a *Apply) verifyNarrow(ctx context.Context, p prepared) error {
	s, err := a.Hosts.Narrow(ctx, p.tenant, p.target.ID, p.narrowID)
	if err != nil {
		return fmt.Errorf("%w: the narrow account could not log in", ErrVerifyFailed)
	}
	defer s.Close()
	cfg := privexec.Config{Mode: privexec.ModeHelper, HelperSHA: privexec.HelperSHA256()}
	rep := privexec.Preflight(ctx, s, cfg, privexec.RoleScan)
	if len(rep.Missing) > 0 || !rep.HelperPresent || !rep.HelperSHAOK || !rep.NoPasswdOK {
		return fmt.Errorf("%w: the helper is not usable by the narrow account", ErrVerifyFailed)
	}
	if rep.PrivilegeClass != classHelper {
		return fmt.Errorf("%w: the narrow account's privilege class is %q, expected %q", ErrVerifyFailed, rep.PrivilegeClass, classHelper)
	}
	h, err := privexec.Wrap(s, cfg)
	if err != nil {
		return fmt.Errorf("%w: helper mode could not start", ErrVerifyFailed)
	}
	unreadable := 0
	for _, path := range p.lines.Items {
		if _, err := h.Run(ctx, "stat", path); err != nil {
			unreadable++
		}
	}
	if unreadable > 0 {
		return fmt.Errorf("%w: %d of %d planned files are not reachable by the narrow account", ErrVerifyFailed, unreadable, len(p.lines.Items))
	}
	if p.lines.ConfigTest != "" {
		if _, err := h.Run(ctx, "config-test", p.lines.ConfigTest); err != nil {
			return fmt.Errorf("%w: the helper's config-test failed", ErrVerifyFailed)
		}
	}
	return nil
}
