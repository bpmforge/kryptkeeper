// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"embed"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"kryptkeeper/internal/codescan/cli"
)

// The crypto posture half of the demo. Certificates alone leave every crypto
// estate page empty, so the seeder also scans a small sample repository with
// the real scanner and, when the try-it stack runs an OpenBao server, connects
// it as a read-only source. Both go through the public API like the rest.

// The sample repository's files carry a .demo suffix so this repository's own
// code scan, and any other scanner, does not read them as code.
//
//go:embed demodata/repo
var demoRepoFS embed.FS

const (
	demoRepoURL    = "https://git.demo.example/demo/payments-api"
	demoRepoCommit = "de30c0de00000000000000000000000000000001"
	demoRepoBranch = "main"
	demoVaultName  = "Demo OpenBao"
	demoVaultCred  = "Demo OpenBao posture token"

	// The try-it stack names its OpenBao server and posture token here.
	// Environment variables rather than flags: an older seeder image given a
	// newer compose file ignores them instead of refusing an unknown flag.
	envDemoVaultURL       = "KRYPTKEEPER_DEMO_VAULT_URL"
	envDemoVaultToken     = "KRYPTKEEPER_DEMO_VAULT_TOKEN"
	envDemoVaultTokenFile = "KRYPTKEEPER_DEMO_VAULT_TOKEN_FILE"
)

// demoVaultToken reads the posture token from the environment, or from the
// file the try-it stack's OpenBao setup writes it to.
func demoVaultToken(getenv func(string) string) (string, error) {
	if t := strings.TrimSpace(getenv(envDemoVaultToken)); t != "" {
		return t, nil
	}
	path := strings.TrimSpace(getenv(envDemoVaultTokenFile))
	if path == "" {
		return "", nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read %s: %w", envDemoVaultTokenFile, err)
	}
	return strings.TrimSpace(string(b)), nil
}

// writeDemoRepo lays the sample repository out under dir and adds a freshly
// generated private key, so the scanner reports a committed key without one
// ever being stored in this source tree.
func writeDemoRepo(dir string) error {
	err := fs.WalkDir(demoRepoFS, "demodata/repo", func(p string, e fs.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := demoRepoFS.ReadFile(p)
		if err != nil {
			return err
		}
		rel := strings.TrimSuffix(strings.TrimPrefix(p, "demodata/repo/"), ".demo")
		dst := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		return os.WriteFile(dst, b, 0o600)
	})
	if err != nil {
		return err
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Join(dir, "deploy"), 0o700); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "deploy", "legacy-signing.key"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
}

// scanDemoRepo runs the scanner over dir and uploads the result as the
// default branch of the sample repository. An empty dir retires everything the
// repository reported before, which is how reset clears it.
func (d *demoRunner) scanDemoRepo(ctx context.Context, opts demoOptions, dir string) (string, error) {
	getenv := func(k string) string {
		if k == cli.EnvAPIKey {
			return opts.token
		}
		return ""
	}
	args := []string{"code", dir, "--fail-on", "none",
		"--upload", "--hub", opts.hub, "--repo-url", demoRepoURL, "--commit", demoRepoCommit,
		"--ref", "refs/heads/" + demoRepoBranch, "--default-branch", demoRepoBranch}
	if opts.caFile != "" {
		args = append(args, "--ca-file", opts.caFile)
	}
	var stderr bytes.Buffer
	if code := cli.MainWithEnv(ctx, args, io.Discard, &stderr, version, getenv); code > 1 {
		return "", fmt.Errorf("code scan exited %d: %s", code, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(stderr.String()), nil
}

func (d *demoRunner) seedCode(ctx context.Context, opts demoOptions) error {
	dir, err := os.MkdirTemp("", "kk-demo-repo-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := writeDemoRepo(dir); err != nil {
		return fmt.Errorf("write sample repository: %w", err)
	}
	msg, err := d.scanDemoRepo(ctx, opts, dir)
	if err != nil {
		return err
	}
	d.say("code: scanned the sample repository %s (%s)", demoRepoURL, msg)
	return nil
}

func (d *demoRunner) resetCode(ctx context.Context, opts demoOptions) error {
	var repos struct {
		Data []struct {
			Repository string `json:"repository"`
		} `json:"data"`
	}
	if err := d.c.do(ctx, http.MethodGet, "/api/v1/code/repositories", nil, &repos); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return nil // a hub older than 1.4 has no code inventory
		}
		return err
	}
	found := false
	for _, r := range repos.Data {
		found = found || r.Repository == strings.TrimPrefix(demoRepoURL, "https://")
	}
	if !found {
		return nil
	}
	dir, err := os.MkdirTemp("", "kk-demo-repo-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if _, err := d.scanDemoRepo(ctx, opts, dir); err != nil {
		return err
	}
	d.say("code: retired the sample repository's findings")
	return nil
}

type demoID struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// seedVault connects the try-it stack's OpenBao server as a source. It is
// skipped when no server is named, so `demo seed` against any other hub only
// adds certificates and code.
func (d *demoRunner) seedVault(ctx context.Context, vaultURL, token string) error {
	if vaultURL == "" || token == "" {
		return nil
	}
	var sources struct {
		Data []demoID `json:"data"`
	}
	if err := d.c.do(ctx, http.MethodGet, "/api/v1/crypto/sources", nil, &sources); err != nil {
		return err
	}
	for _, s := range sources.Data {
		if s.Name == demoVaultName {
			d.say("vault: %s already connected", demoVaultName)
			return nil
		}
	}
	var cred struct {
		Data demoID `json:"data"`
	}
	credBody := map[string]any{"name": demoVaultCred, "credential_type": "api_token", "payload": map[string]string{"token": token}}
	if err := d.c.do(ctx, http.MethodPost, "/api/v1/credentials", credBody, &cred); err != nil {
		return fmt.Errorf("store the OpenBao token: %w", err)
	}
	var src struct {
		Data demoID `json:"data"`
	}
	srcBody := map[string]any{
		"provider": "vault", "name": demoVaultName, "endpoint_url": vaultURL,
		"credential_ref": cred.Data.ID, "schedule_minutes": 60,
	}
	if err := d.c.do(ctx, http.MethodPost, "/api/v1/crypto/sources", srcBody, &src); err != nil {
		return fmt.Errorf("connect %s: %w", demoVaultName, err)
	}
	if err := d.c.do(ctx, http.MethodPost, "/api/v1/crypto/sources/"+src.Data.ID+"/refresh", nil, nil); err != nil && !isStatus(err, http.StatusConflict) {
		return fmt.Errorf("refresh %s: %w", demoVaultName, err)
	}
	status, err := d.waitSource(ctx, src.Data.ID, 90*time.Second)
	if err != nil {
		return err
	}
	d.say("vault: connected %s at %s (last run %s)", demoVaultName, vaultURL, status)
	return nil
}

// waitSource polls until the source has finished a run. A run that does not
// finish in time is reported, not treated as a seeding failure: the schedule
// picks it up.
func (d *demoRunner) waitSource(ctx context.Context, id string, wait time.Duration) (string, error) {
	deadline := time.Now().Add(wait)
	for {
		var s struct {
			Data struct {
				LastRunAt      string `json:"last_run_at"`
				LastStatus     string `json:"last_status"`
				LastErrorClass string `json:"last_error_class"`
			} `json:"data"`
		}
		if err := d.c.do(ctx, http.MethodGet, "/api/v1/crypto/sources/"+id, nil, &s); err != nil {
			return "", err
		}
		if s.Data.LastRunAt != "" && s.Data.LastStatus != "running" {
			if s.Data.LastErrorClass != "" {
				return s.Data.LastStatus + ", " + s.Data.LastErrorClass, nil
			}
			return s.Data.LastStatus, nil
		}
		if time.Now().After(deadline) {
			return "still running", nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

func (d *demoRunner) resetVault(ctx context.Context) error {
	var sources struct {
		Data []demoID `json:"data"`
	}
	if err := d.c.do(ctx, http.MethodGet, "/api/v1/crypto/sources", nil, &sources); err != nil {
		if isStatus(err, http.StatusNotFound) {
			return nil // a hub older than 1.3 has no crypto sources
		}
		return err
	}
	for _, s := range sources.Data {
		if s.Name != demoVaultName {
			continue
		}
		if err := d.c.do(ctx, http.MethodDelete, "/api/v1/crypto/sources/"+s.ID, nil, nil); err != nil && !isStatus(err, http.StatusNotFound) {
			return fmt.Errorf("remove %s: %w", demoVaultName, err)
		}
		d.say("vault: removed %s", demoVaultName)
	}
	var creds struct {
		Data struct {
			Items []demoID `json:"items"`
		} `json:"data"`
	}
	if err := d.c.do(ctx, http.MethodGet, "/api/v1/credentials", nil, &creds); err != nil {
		return err
	}
	for _, c := range creds.Data.Items {
		if c.Name != demoVaultCred {
			continue
		}
		if err := d.c.do(ctx, http.MethodDelete, "/api/v1/credentials/"+c.ID, nil, nil); err != nil && !isStatus(err, http.StatusNotFound) {
			return fmt.Errorf("remove %s: %w", demoVaultCred, err)
		}
	}
	return nil
}

// seedPosture adds the crypto estate half. A failure here is reported and the
// certificate half stays seeded: the demo is still usable without it.
func (d *demoRunner) seedPosture(ctx context.Context, opts demoOptions) {
	if err := d.seedCode(ctx, opts); err != nil {
		d.say("warning: code scan not seeded: %v", err)
	}
	if err := d.seedVault(ctx, opts.vaultURL, opts.vaultToken); err != nil {
		d.say("warning: OpenBao source not seeded: %v", err)
	}
}

func (d *demoRunner) resetPosture(ctx context.Context, opts demoOptions) error {
	return errors.Join(d.resetCode(ctx, opts), d.resetVault(ctx))
}
