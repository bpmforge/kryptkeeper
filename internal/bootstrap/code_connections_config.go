// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package bootstrap

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// W45-06 (D-373): the two settings of hub-scheduled repository scans. Both
// default to off/1 so a hub upgraded to 1.7 changes nothing until an operator
// opts in; the connection routes answer not_supported while the flag is off.
const (
	configKeyCodeScanEnabled     = "code_scan.scheduled.enabled"
	configKeyCodeScanConcurrency = "code_scan.scheduled.concurrency"
	configCategoryCodeScan       = "code_scan"

	// CodeScanDefaultConcurrency and CodeScanMaxConcurrency bound the jobs
	// that run at once (design: default 1, at most 4).
	CodeScanDefaultConcurrency = 1
	CodeScanMaxConcurrency     = 4
)

var codeScanEnabledDef = configKeyDef{
	Key: configKeyCodeScanEnabled, EnvVar: "KRYPTKEEPER_CODE_SCAN_SCHEDULED_ENABLED", Category: configCategoryCodeScan, RestartRequired: true,
}

var codeScanConcurrencyDef = configKeyDef{
	Key: configKeyCodeScanConcurrency, EnvVar: "KRYPTKEEPER_CODE_SCAN_SCHEDULED_CONCURRENCY", Category: configCategoryCodeScan, RestartRequired: true,
}

func validateCodeScanConcurrency(value string) error {
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || n < 1 || n > CodeScanMaxConcurrency {
		return fmt.Errorf("must be a whole number from 1 to %d", CodeScanMaxConcurrency)
	}
	return nil
}

func validateCodeScanEnabled(value string) error {
	if _, err := strconv.ParseBool(strings.TrimSpace(value)); err != nil {
		return fmt.Errorf("must be true or false")
	}
	return nil
}

// codeScanSetting is the effective value of a key: the database override,
// else the environment default. A nil store falls back to the environment so
// the flag still works while the config store is down.
func codeScanSetting(ctx context.Context, store ConfigStore, def configKeyDef) (string, error) {
	if store != nil {
		entry, ok, err := store.Get(ctx, def.Key)
		if err != nil {
			return "", err
		}
		if ok {
			return strings.TrimSpace(entry.Value), nil
		}
	}
	return strings.TrimSpace(os.Getenv(def.EnvVar)), nil
}

// CodeScanScheduledEnabled reports whether scheduled code scans are on.
// An unparsable stored value reads as off: the feature never starts by accident.
func CodeScanScheduledEnabled(ctx context.Context, store ConfigStore) (bool, error) {
	v, err := codeScanSetting(ctx, store, codeScanEnabledDef)
	if err != nil {
		return false, err
	}
	on, perr := strconv.ParseBool(v)
	return perr == nil && on, nil
}

// CodeScanScheduledConcurrency is how many scheduled jobs may run at once.
func CodeScanScheduledConcurrency(ctx context.Context, store ConfigStore) (int, error) {
	v, err := codeScanSetting(ctx, store, codeScanConcurrencyDef)
	if err != nil {
		return CodeScanDefaultConcurrency, err
	}
	if validateCodeScanConcurrency(v) != nil {
		return CodeScanDefaultConcurrency, nil
	}
	n, _ := strconv.Atoi(v)
	return n, nil
}
