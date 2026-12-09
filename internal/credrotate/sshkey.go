// Copyright 2026 Kryptkeeper Authors
//
// SPDX-License-Identifier: Apache-2.0

package credrotate

import (
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"

	"kryptkeeper/internal/credversions"
	"kryptkeeper/internal/cryptoact"
)

// fieldPrevLine holds, in the new version's sealed payload, the old key's
// authorized_keys line exactly as the target had it (its options included), so
// an undo puts back the same restrictions. It is a public key and options.
const fieldPrevLine = "kk_previous_authorized_line"

// Scripts run on the target through `sh -c`. The path is the account's own
// authorized_keys; nothing here is built from a secret or from input.
const (
	readAKScript = `f="$HOME/.ssh/authorized_keys"; if [ -f "$f" ]; then cat -- "$f" 2>/dev/null; fi`

	// writeAKScript replaces the file with its standard input through a temp
	// file in the same directory and an atomic rename, so a login that arrives
	// meanwhile sees the old file or the new one and never a short one. A
	// symlinked file is written through to its target.
	writeAKScript = `set -e; umask 077
f="$HOME/.ssh/authorized_keys"
if [ -L "$f" ]; then f=$(readlink -f -- "$f"); fi
d=$(dirname -- "$f")
mkdir -p -- "$d"
t=$(mktemp "$d/.kk-ak.XXXXXX")
trap 'rm -f -- "$t"' EXIT
cat > "$t"
chmod 600 "$t"
mv -f -- "$t" "$f"
trap - EXIT`
)

const checkLoginScript = "true"

// sshAccount is one parsed ssh_key payload.
type sshAccount struct {
	user    string
	port    int
	signer  ssh.Signer
	pub     ssh.PublicKey
	prevRaw string
}

func parseSSH(p Payload) (sshAccount, error) {
	signer, err := ssh.ParsePrivateKey([]byte(p.str("private_key_pem")))
	if err != nil || p.str("user") == "" {
		return sshAccount{}, ErrNotRotatable
	}
	return sshAccount{user: p.str("user"), port: p.num("port"), signer: signer, pub: signer.PublicKey(), prevRaw: p.str(fieldPrevLine)}, nil
}

// dial logs in as the payload's account, with its key or password, to the
// target's pinned host key.
func (j *job) dial(ctx context.Context, p Payload, signer ssh.Signer, password []byte) (Shell, error) {
	if j.r.Dialer == nil {
		return nil, ErrNotConfigured
	}
	pinRaw := j.target.HostKey
	if pinRaw == "" {
		pinRaw = p.str("host_public_key")
	}
	pin, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pinRaw))
	if err != nil {
		return nil, fmt.Errorf("%w: no host key is pinned", ErrNotRotatable)
	}
	port := j.target.Port
	if port == 0 {
		port = p.num("port")
	}
	if port == 0 {
		port = 22
	}
	sh, err := j.r.Dialer.Dial(ctx, DialSpec{Host: j.target.Host, Port: port, User: p.str("user"), HostKey: pin, Signer: signer, Password: password})
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrLoginFailed // the dial error can carry the host and the user
	}
	return sh, nil
}

func (j *job) loginKey(ctx context.Context, a sshAccount, p Payload) (Shell, error) {
	sh, err := j.dial(ctx, p, a.signer, nil)
	if err != nil {
		return nil, err
	}
	if _, err := sh.RunStdin(ctx, nil, "sh", "-c", checkLoginScript); err != nil {
		_ = sh.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrLoginFailed
	}
	return sh, nil
}

func readAK(ctx context.Context, sh Shell) (string, error) {
	out, err := sh.RunStdin(ctx, nil, "sh", "-c", readAKScript)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", ErrRemote
	}
	return string(out), nil
}

func writeAK(ctx context.Context, sh Shell, content string) error {
	if _, err := sh.RunStdin(ctx, []byte(content), "sh", "-c", writeAKScript); err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrRemote
	}
	return nil
}

// editAK reads the file through sh, applies edit and writes the result back
// when it changed. edit returns the new content and how many key lines it
// removed; mustHold is the key the login uses and the file must keep.
func editAK(ctx context.Context, sh Shell, mustHold []byte, edit func(string) (string, int)) error {
	before, err := readAK(ctx, sh)
	if err != nil {
		return err
	}
	after, removed := edit(before)
	if after == before {
		return nil
	}
	if err := safeAKWrite(before, after, mustHold, removed); err != nil {
		return err
	}
	return writeAK(ctx, sh, after)
}

func (j *job) sshPayloads(ctx context.Context) (st state, cur Payload, err error) {
	st, err = j.r.state(ctx, j.tenant, j.ref)
	if err != nil {
		return st, nil, err
	}
	cur, err = j.r.open(st.cur)
	return st, cur, err
}

func (j *job) describeSSH(ctx context.Context) (before, after map[string]string, steps, undo []cryptoact.PlannedStep, err error) {
	st, p, err := j.sshPayloads(ctx)
	if err != nil {
		return
	}
	acct, err := parseSSH(p)
	if err != nil {
		return
	}
	sh, err := j.loginKey(ctx, acct, p)
	if err != nil {
		return
	}
	defer sh.Close()
	content, err := readAK(ctx, sh)
	if err != nil {
		return
	}
	lines := findAKLines(content, acct.pub.Marshal())
	if len(lines) == 0 {
		err = fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, ErrKeyLineNotFound)
		return
	}
	fp := ssh.FingerprintSHA256(acct.pub)
	common := map[string]string{"tenant": j.tenant, "kind": string(KindSSHKey), "account": acct.user, "host": j.target.Host}
	with := func(extra map[string]string) map[string]string {
		m := map[string]string{}
		for k, v := range common {
			m[k] = v
		}
		for k, v := range extra {
			m[k] = v
		}
		return m
	}
	before = with(map[string]string{"key_fingerprint": fp, "key_lines": strconv.Itoa(len(lines)), "version": strconv.Itoa(st.cur.Number)})
	after = with(map[string]string{"key_fingerprint": "a new ed25519 key made at run time", "old_key": "removed from authorized_keys after the switch; the old version is kept until the grace period ends"})
	steps = []cryptoact.PlannedStep{
		{Call: callStageSSH, Params: with(nil), Precondition: map[string]string{"previous_slot": "free", "target": "not blocked"}, Expect: map[string]string{"pending_version": "staged"}},
		{Call: callInstallKey, Params: with(nil), Precondition: map[string]string{"old_key_fingerprint": fp}, Expect: map[string]string{"authorized_keys": "holds the old and the new key"}},
		{Call: callVerifyNewKey, Params: with(nil), Expect: map[string]string{"login_with_new_key": "ok"}},
		{Call: callSwitch, Params: with(nil), Expect: map[string]string{"current_version": "the new key"}},
		{Call: callRemoveOldKey, Params: with(map[string]string{"old_key_fingerprint": fp}), Expect: map[string]string{"authorized_keys": "holds only the new key of this credential"}},
	}
	undo = []cryptoact.PlannedStep{
		{Call: callRestoreOldKey, Params: with(map[string]string{"old_key_fingerprint": fp}), Expect: map[string]string{"authorized_keys": "holds the old key again, with its options"}},
		{Call: callSwitchBack, Params: with(nil), Expect: map[string]string{"current_version": "the old key"}},
		{Call: callRemoveNewKey, Params: with(nil), Expect: map[string]string{"authorized_keys": "no leftover key of this rotation"}},
	}
	return before, after, steps, undo, nil
}

// stageSSH generates the new key in the hub and stages it as the pending
// version before the target is touched. A pending version already there means
// the step ran before and was not recorded.
func (j *job) stageSSH(ctx context.Context) error {
	st, p, err := j.sshPayloads(ctx)
	if err != nil {
		return err
	}
	if st.inFlight() {
		return nil
	}
	if !st.idle() {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, credversions.ErrPreviousBusy)
	}
	if err := j.targetOK(); err != nil {
		return err
	}
	old, err := parseSSH(p)
	if err != nil {
		return err
	}
	sh, err := j.loginKey(ctx, old, p)
	if err != nil {
		return err
	}
	defer sh.Close()
	content, err := readAK(ctx, sh)
	if err != nil {
		return err
	}
	lines := findAKLines(content, old.pub.Marshal())
	if len(lines) == 0 {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, ErrKeyLineNotFound)
	}
	_, privK, err := ed25519.GenerateKey(j.r.rand())
	if err != nil {
		return err
	}
	block, err := ssh.MarshalPrivateKey(privK, "")
	if err != nil {
		return err
	}
	pemBytes := pem.EncodeToMemory(block)
	defer clear(pemBytes)
	defer clear(privK)
	np := p.clone()
	np.set("private_key_pem", string(pemBytes))
	np.set(fieldPrevLine, lines[0].Raw)
	env, err := j.r.seal(np)
	if err != nil {
		return err
	}
	if _, err := j.r.Versions.BeginRotation(ctx, j.tenant, j.ref, env); err != nil {
		if errors.Is(err, credversions.ErrPreviousBusy) {
			return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, err)
		}
		return err
	}
	return nil
}

// installNewKey appends the new public key to the account's own
// authorized_keys over a login with the old key, with the old line's options.
func (j *job) installNewKey(ctx context.Context) error {
	st, p, err := j.sshPayloads(ctx)
	if err != nil {
		return err
	}
	if st.switched() {
		return nil
	}
	if !st.hasPend {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, credversions.ErrNoPending)
	}
	np, err := j.r.open(*st.pending)
	if err != nil {
		return err
	}
	newAcct, err := parseSSH(np)
	if err != nil {
		return err
	}
	oldAcct, err := parseSSH(p)
	if err != nil {
		return err
	}
	var opts []string
	if k, ok := parseAKLine(newAcct.prevRaw); ok {
		opts = k.Options
	}
	line := akKeyLine(newAcct.pub, opts, markerFor(j.tenant, j.ref))
	sh, err := j.loginKey(ctx, oldAcct, p)
	if err != nil {
		return err
	}
	defer sh.Close()
	return editAK(ctx, sh, oldAcct.pub.Marshal(), func(c string) (string, int) {
		out, _ := addAK(c, line)
		return out, 0
	})
}

// verifyNewKey is the login with the new key, before the switch.
func (j *job) verifyNewKey(ctx context.Context) error {
	st, _, err := j.sshPayloads(ctx)
	if err != nil {
		return err
	}
	if st.switched() {
		return nil
	}
	if !st.hasPend {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, credversions.ErrNoPending)
	}
	np, err := j.r.open(*st.pending)
	if err != nil {
		return err
	}
	acct, err := parseSSH(np)
	if err != nil {
		return err
	}
	sh, err := j.loginKey(ctx, acct, np)
	if err != nil {
		return err
	}
	return sh.Close()
}

// removeOldKey removes the old key's lines, duplicates included, over a login
// with the new key. It is the last step: until it runs both keys work.
func (j *job) removeOldKey(ctx context.Context) error {
	st, p, err := j.sshPayloads(ctx)
	if err != nil {
		return err
	}
	if !st.switched() {
		return fmt.Errorf("%w: %w", cryptoact.ErrPrecondition, credversions.ErrNoPrevious)
	}
	op, err := j.r.open(*st.prev)
	if err != nil {
		return err
	}
	oldAcct, err := parseSSH(op)
	if err != nil {
		return err
	}
	newAcct, err := parseSSH(p)
	if err != nil {
		return err
	}
	sh, err := j.loginKey(ctx, newAcct, p)
	if err != nil {
		return err
	}
	defer sh.Close()
	return editAK(ctx, sh, newAcct.pub.Marshal(), func(c string) (string, int) {
		return removeAK(c, oldAcct.pub.Marshal())
	})
}

// verifySSH logs in with the stored current key and reads the file back.
func (j *job) verifySSH(ctx context.Context) (cryptoact.VerifyResult, error) {
	st, p, err := j.sshPayloads(ctx)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	acct, err := parseSSH(p)
	if err != nil {
		return cryptoact.VerifyResult{}, err
	}
	var bad []string
	sh, err := j.loginKey(ctx, acct, p)
	if err != nil {
		if ctx.Err() != nil {
			return cryptoact.VerifyResult{}, ctx.Err()
		}
		return cryptoact.VerifyResult{Mismatches: []string{"login"}}, nil
	}
	defer sh.Close()
	content, err := readAK(ctx, sh)
	if err != nil {
		return cryptoact.VerifyResult{Mismatches: []string{"authorized_keys_read"}}, nil
	}
	if len(findAKLines(content, acct.pub.Marshal())) == 0 {
		bad = append(bad, "new_key_missing")
	}
	if st.hasPre {
		if op, err := j.r.open(*st.prev); err == nil {
			if oa, err := parseSSH(op); err == nil && len(findAKLines(content, oa.pub.Marshal())) > 0 {
				bad = append(bad, "old_key_present")
			}
		}
	}
	return cryptoact.VerifyResult{OK: len(bad) == 0, Mismatches: bad}, nil
}

// restoreOldKey is undo step one: put the old key's line back, with its
// options, over whichever login works. It runs before the switch back, so the
// key the hub falls back to is already accepted.
func (j *job) restoreOldKey(ctx context.Context) error {
	st, p, err := j.sshPayloads(ctx)
	if err != nil {
		return err
	}
	if !st.switched() {
		return nil // nothing was removed yet, or nothing started
	}
	op, err := j.r.open(*st.prev)
	if err != nil {
		return err
	}
	oldAcct, err := parseSSH(op)
	if err != nil {
		return err
	}
	newAcct, err := parseSSH(p)
	if err != nil {
		return err
	}
	line := newAcct.prevRaw
	if _, ok := parseAKLine(line); !ok {
		line = akKeyLine(oldAcct.pub, nil, "")
	}
	if sh, err := j.loginKey(ctx, newAcct, p); err == nil {
		defer sh.Close()
		return editAK(ctx, sh, newAcct.pub.Marshal(), func(c string) (string, int) {
			out, _ := addAK(c, line)
			return out, 0
		})
	} else if ctx.Err() != nil {
		return ctx.Err()
	}
	// The new key does not log in. The old one must, or there is no way in.
	sh, err := j.loginKey(ctx, oldAcct, op)
	if err != nil {
		return err
	}
	return sh.Close()
}

// removeNewKey is the last undo step: after the switch back, remove the lines
// this rotation added, found by its marker, except the key now current.
func (j *job) removeNewKey(ctx context.Context) error {
	st, p, err := j.sshPayloads(ctx)
	if err != nil {
		return err
	}
	if !st.idle() {
		return nil // the switch back has not happened; the next resume does it first
	}
	acct, err := parseSSH(p)
	if err != nil {
		return err
	}
	sh, err := j.loginKey(ctx, acct, p)
	if err != nil {
		return err
	}
	defer sh.Close()
	marker := markerFor(j.tenant, j.ref)
	return editAK(ctx, sh, acct.pub.Marshal(), func(c string) (string, int) {
		if !strings.Contains(c, marker) {
			return c, 0
		}
		return removeMarkedAK(c, marker, acct.pub.Marshal())
	})
}
