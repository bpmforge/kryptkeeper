// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"kryptkeeper/internal/agentinstall"
	"kryptkeeper/internal/egress"
)

// SSHDialer is the production Dialer. A key login goes through the installer's
// own SSH executor (agentinstall.NewSSHExecutor); a password login, which that
// executor does not offer, uses the same pinned-host-key callback and the same
// egress policy over golang.org/x/crypto/ssh. The host key is always pinned
// and a login never falls back to an unpinned one.
type SSHDialer struct {
	Timeout time.Duration
}

var _ Dialer = SSHDialer{}

var dialPolicy = egress.Policy{AllowPrivate: true, AllowLoopback: true}

func hostKeyAlgs(pub ssh.PublicKey) []string {
	if pub.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{pub.Type()}
}

// Dial opens one login.
func (d SSHDialer) Dial(ctx context.Context, spec DialSpec) (Shell, error) {
	if spec.HostKey == nil {
		return nil, fmt.Errorf("credrotate: a host key pin is required")
	}
	timeout := d.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	if spec.Signer != nil {
		return agentinstall.NewSSHExecutor(ctx, agentinstall.SSHTarget{
			Host: spec.Host, Port: spec.Port, User: spec.User, Signer: spec.Signer,
			HostKeyCallback:   agentinstall.PinnedHostKeyCallback(spec.HostKey),
			HostKeyAlgorithms: hostKeyAlgs(spec.HostKey),
			DialTimeout:       timeout,
		})
	}
	if len(spec.Password) == 0 {
		return nil, fmt.Errorf("credrotate: no key and no password to log in with")
	}
	addr := net.JoinHostPort(spec.Host, fmt.Sprint(spec.Port))
	conn, err := (&net.Dialer{Timeout: timeout, Control: dialPolicy.DialControl()}).DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	pw := string(spec.Password)
	cc, chans, reqs, err := ssh.NewClientConn(conn, addr, &ssh.ClientConfig{
		User:              spec.User,
		Auth:              []ssh.AuthMethod{ssh.Password(pw)},
		HostKeyCallback:   agentinstall.PinnedHostKeyCallback(spec.HostKey),
		HostKeyAlgorithms: hostKeyAlgs(spec.HostKey),
		Timeout:           timeout,
	})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &passwordShell{client: ssh.NewClient(cc, chans, reqs)}, nil
}

// passwordShell runs commands over a password login.
type passwordShell struct{ client *ssh.Client }

func (s *passwordShell) Close() error { return s.client.Close() }

func (s *passwordShell) RunStdin(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	session, err := s.client.NewSession()
	if err != nil {
		return nil, err
	}
	defer session.Close()
	if stdin != nil {
		session.Stdin = bytes.NewReader(stdin)
	}
	type result struct {
		out []byte
		err error
	}
	done := make(chan result, 1)
	cmd := quoteJoin(name, args)
	go func() {
		out, err := session.CombinedOutput(cmd)
		done <- result{out, err}
	}()
	select {
	case r := <-done:
		return r.out, r.err
	case <-ctx.Done():
		_ = session.Signal(ssh.SIGKILL) // best-effort kill on a session that is being torn down
		return nil, ctx.Err()
	}
}

func quoteJoin(name string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	for _, a := range append([]string{name}, args...) {
		parts = append(parts, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
	}
	return strings.Join(parts, " ")
}
