// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package aws

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"time"

	"kryptkeeper/internal/cryptoact"
)

func sortStrings(s []string) { slices.Sort(s) }

const (
	retryAttempts = 4
	retryBase     = 250 * time.Millisecond
)

// env is what both actions share.
type env struct {
	f      Factories
	pol    Policy
	now    func() time.Time
	sleep  func(ctx context.Context, d time.Duration)
	jitter func(d time.Duration) time.Duration
}

func newEnv(f Factories, p Policy) *env {
	return &env{f: f, pol: p, now: time.Now, sleep: ctxSleep,
		jitter: func(d time.Duration) time.Duration { return d/2 + rand.N(d/2+1) }}
}

func ctxSleep(ctx context.Context, d time.Duration) {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
	case <-t.C:
	}
}

// retry runs fn, retrying only a throttle, with backoff and jitter (W46-01
// section 8). Any other error returns at once.
func (e *env) retry(ctx context.Context, call string, fn func() error) error {
	delay := retryBase
	var err error
	for i := 0; i < retryAttempts; i++ {
		err = scrub(call, fn())
		if err == nil || !errors.Is(err, ErrThrottled) {
			return err
		}
		if i == retryAttempts-1 {
			break
		}
		e.sleep(ctx, e.jitter(delay))
		if ctx.Err() != nil {
			return ctx.Err()
		}
		delay *= 2
	}
	return err
}

var (
	keyARNRe = regexp.MustCompile(`^arn:(aws|aws-cn|aws-us-gov):kms:([a-z0-9-]+):([0-9]{12}):key/([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|mrk-[0-9a-f]{32})$`)
	bucketRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)
	regionRe = regexp.MustCompile(`^[a-z]{2}(-[a-z]+)+-[0-9]+$`)
)

// keyRegion returns the region of a key ARN, or an error for anything else:
// an alias, a bare key id or another service's ARN is never accepted.
func keyRegion(arn string) (string, error) {
	m := keyARNRe.FindStringSubmatch(arn)
	if m == nil {
		return "", fmt.Errorf("%w: a full KMS key ARN is required", ErrIneligible)
	}
	return m[2], nil
}

func b2s(b bool) string { return strconv.FormatBool(b) }

// reqCheck validates the identifiers every PlanRequest carries.
func reqCheck(req cryptoact.PlanRequest) error {
	if req.Tenant == "" || req.SourceID == "" || req.ResourceID == "" {
		return fmt.Errorf("%w: tenant, source and resource are required", cryptoact.ErrInvalidPlan)
	}
	return nil
}

// stepGuard checks what every Execute and Undo checks first: the plan's
// tenant matches the caller's and the step targets the plan's resource.
func stepGuard(in cryptoact.StepInput) error {
	if in.Tenant == "" || in.Step.Params["tenant"] != in.Tenant || in.Step.Target != in.Plan.Resource.ID {
		return fmt.Errorf("%w: step does not belong to this tenant and resource", cryptoact.ErrInvalidPlan)
	}
	return nil
}

func precondErr(what string) error {
	return fmt.Errorf("%w: %s changed since the plan", cryptoact.ErrPrecondition, what)
}

func mismatchList(m map[string]bool) []string {
	var out []string
	for k, bad := range m {
		if bad {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func tenantOf(plan cryptoact.Plan) string {
	if len(plan.Steps) > 0 {
		return plan.Steps[0].Params["tenant"]
	}
	return ""
}
