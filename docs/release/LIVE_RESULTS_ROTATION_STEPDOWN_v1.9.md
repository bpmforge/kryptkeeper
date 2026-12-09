# Live results: rotation and Linux step-down, 1.9

Run on 2026-12-08 on the lab runner. **Result: 94 of 94 checks passed.**

## What ran

- The production executors (`access.credential.rotate`, `access.stepdown.apply`,
  `access.credential.retire`), the run engine, the credential version store and sealer on SQLite, and
  the production SSH client.
- Targets: throwaway Debian 12 and Rocky Linux 9 **containers** running OpenSSH, rootless Podman.
- Vault side: OpenBao 2.7.3 and HashiCorp Vault 1.17.6 in dev mode over **plain HTTP**.
- Harness: `tests/live/credrotate/` (`run.sh`).

"Hub killed" means the worker was stopped after a step had changed the target and before the step was
recorded, and a new worker resumed from the database. No operating system process was killed.

## SSH key rotation

| Row | What | Debian 12 | Rocky 9 | Evidence |
|---|---|---|---|---|
| RS01 | ssh key rotation: run done, verify ok | PASS | PASS | 5 step calls, run done |
| RS02 | ssh key rotation: old key refused afterwards, new key line carries the old options, foreign lines (comment, options, blank line, no final newline) identical, file 0600 owned by the account, other payload fields kept | PASS | PASS | all held |
| RS03 | ssh key rotation: stored current key logs in after every step; old key accepted until the last step (remove_old_key_line) and refused only after it | PASS | PASS | 5 snapshots, current key logged in after each, old key refused only after the last |
| RS04 | ssh key rotation: hub killed after each of the 5 steps (before the run recorded it), invariant checked at the kill, fresh worker resumes to done with the same end state | PASS | PASS | 5 of 5 kill points |
| RS05 | ssh key rotation undo inside grace: old key line (with its options) back, new key line gone, foreign lines intact, one version left | PASS | PASS | restored |
| RS06 | ssh key rotation: new key not accepted by the target (line removed behind the hub) -> rolled_back, old key still logs in, no pending version, no leftover key line | PASS | PASS | rolled_back, old key intact |
| RS07 | ssh key rotation: no private key or payload field in any table (sealed envelopes only) | PASS | PASS | database dump clean |

## Linux password rotation

The account runs `passwd` with no arguments, over an SSH exec session with no terminal, and is given
`old\nnew\nnew\n` on standard input. This worked on both images with their default PAM stacks. `chpasswd` was
not needed and the production code did not change.

| Row | What | Debian 12 | Rocky 9 | Evidence |
|---|---|---|---|---|
| RP01 | linux password rotation: `passwd` reads old, new, new from standard input over a plain exec session (no pty), run done and verified | PASS | PASS | 3 step calls |
| RP02 | linux password rotation: new password logs in (independent client), old password refused, stored current is the new one | PASS | PASS | new works, old refused |
| RP03 | linux password rotation: a stored version logs in after every step (the window between change_password and switch is covered by the pending version) | PASS | PASS | stage_new_password:stored=true,current=true ; change_password:stored=true,current=false ; switch_current_version:stored=true,current=true |
| RP04 | linux password rotation: hub killed after each of the 3 steps, a stored version logs in at each kill, fresh worker resumes to done | PASS | PASS | 3 of 3 kill points |
| RP05 | linux password rotation undo inside grace: old password set again over the new session, stored current is the old one, one version left | PASS | PASS | old password logs in |
| RP06 | linux password rotation: the target refuses the change (minimum age) -> rolled_back, old password still logs in, no pending version | PASS | PASS | rolled_back, old password intact |
| RP07 | linux password rotation: neither password is in any table or in any run record | PASS | PASS | database dump clean |

## AppRole secret id rotation

| Row | What | OpenBao | Vault | Evidence |
|---|---|---|---|---|
| RA01 | approle rotation: documented policy only; run done, verify ok | PASS | PASS | 3 step calls |
| RA02 | approle rotation: new secret id logs in; the old one still does during grace; both accessors exist; previous version kept | PASS | PASS | new and old both log in, 2 accessors |
| RA03 | approle rotation: the rotating identity cannot read or edit its own role (policy is not wider than the documented four paths) | PASS | PASS | role read and role-id read answer 403 |
| RA04 | approle rotation: Finalize inside grace changes nothing; after grace it destroys the old accessor (old secret id refused, new logs in) and drops the previous version | PASS | PASS | grace respected, old accessor destroyed |
| RA05 | approle rotation: a second Finalize is a no-op | PASS | PASS | no-op; the server answers HTTP 500 to destroying an already-destroyed accessor |
| RA06 | approle rotation undo inside grace: the old secret id is current again and logs in; the new secret id's accessor is destroyed (found by its kk_rotation metadata); nothing else touched | PASS | PASS | old kept, new destroyed |
| RA07 | approle rotation: hub killed after each of the 3 steps; the current secret id logs in at each kill; resume ends done with exactly two accessors (no orphan) | PASS | PASS | 3 of 3 kill points |
| RA08 | approle rotation: payload without secret_id_accessor: Finalize finds the old accessor by secret-id/lookup and destroys it | PASS | PASS | destroyed by lookup |
| RA09 | approle rotation: the new secret id does not log in (destroyed behind the hub) -> rolled_back, old secret id current and valid, no pending version, no orphan accessor | PASS | PASS | rolled_back, old intact |
| RA10 | approle rotation: no secret id in any table or run record | PASS | PASS | database dump clean |
| RA11 | approle rotation: the old secret id was destroyed before grace ended, accessor stored in the payload: Finalize still drops the previous version, so the next rotation is not blocked | PASS | PASS | previous version dropped, new secret id logs in |
| RA12 | approle rotation: the old secret id was destroyed before grace ended, no accessor stored (found by secret-id/lookup): Finalize still drops the previous version, so the next rotation is not blocked | PASS | PASS | previous version dropped, new secret id logs in |

## Linux step-down

SD05b and SD20 passed when the product behaved as it did on the day. Both recorded a limit, described in
the W47-03 lab notes (kept in the development repository).

| Row | What | Debian 12 | Rocky 9 | Evidence |
|---|---|---|---|---|
| SD01 | dry run (Plan) reads the host through the privileged session and changes nothing: plan has 8 steps (stage, account, helper, key, sudoers, one ACL grant, verify, switch) | PASS | PASS | host unchanged after Plan, 8 steps, plan hash bound |
| SD02 | apply: all 8 steps, narrow-account verify, switch; run done and the engine's Verify ok | PASS | PASS | 8 step calls, run done |
| SD03 | apply: account created and marked, helper is the pinned file (root 0755), sudoers drop-in valid (root 0440), authorized_keys owned by the account 0600, key ACL gives the service account read (it could not before), no ownership change, target now references the narrow credential | PASS | PASS | all held |
| SD04 | narrow account, own login, no pty: sudo allows only the helper; discovery (stat, list, read-cert, listeners) and config-test work; arbitrary sudo and the private key are refused | PASS | PASS | sudo -l shows only the helper; shadow and an arbitrary command refused; stat, list, read-cert (certificate; the key refused), config-test and listeners work |
| SD05 | renewal-like host operations through privexec helper mode over the narrow login: backup, install certificate, nginx -t, restore, discard, read-back identical | PASS | PASS | backup, install, nginx -t, restore, discard and read-cert all ran through the helper |
| SD05b | renewal-like key replacement through the helper over the narrow login (backup, install a new key file, restore): all verbs work; what happens to the service account's ACL entry is recorded | PASS | PASS | ACL entries on the key: before 1, after install 0 (service account can read: false), after restore 1 (service account can read: true) |
| SD06 | observation: right after the switch the host is 'observing' (window 48h in this run) and retire is refused while the target still uses the privileged credential or the narrow account is unproven | PASS | PASS | state observing, retire refused (no verified step-down covers this credential: a host is observing, not verified by a real renewal or deployment) |
| SD07 | observation: first use fails (simulated renewal failure) -> target switched back to the privileged credential, audit event with the reason, privileged login works, narrow credential kept, retire refused (not verified), a second failure is a no-op | PASS | PASS | switched back, privileged login works, retire refused |
| SD08 | undo steps after a done run: account and home, helper, sudoers drop-in, key ACL, narrow key line all removed, the stored narrow credential deleted, the bootstrap account's passwd entry, sudoers line and key untouched | PASS | PASS | host clean |
| SD09 | observation: first real use succeeds -> state 'verified', result recorded on the narrow credential, target stays on the narrow credential | PASS | PASS | verified |
| SD10 | retire with the target container STOPPED: run done and verified from stored rows only; the stored privileged copy is destroyed (envelope no longer opens); the row stays as retired | PASS | PASS | done while the host was down; stored copy destroyed |
| SD11 | after retire the source account is untouched: same shadow entry (not locked or expired by Kryptkeeper), same authorized_keys, sudoers line present, and the old key still logs in on the host (the administrator, not Kryptkeeper, closes it) | PASS | PASS | bootstrap account unchanged and usable |
| SD12 | no private key of the bootstrap or the narrow account appears in any table or run record | PASS | PASS | database dump and audit clean |
| SD13 | fail-injection: sudoers drop-in removed: narrow verify fails, nothing is switched (target still on the privileged credential), run rolled_back, host back to its start, narrow credential deleted, no step-down state recorded | PASS | PASS | rolled_back, ref unchanged, host clean |
| SD14 | fail-injection: pinned helper removed: narrow verify fails, nothing is switched (target still on the privileged credential), run rolled_back, host back to its start, narrow credential deleted, no step-down state recorded | PASS | PASS | rolled_back, ref unchanged, host clean |
| SD15 | fail-injection: narrow key line removed from authorized_keys: narrow verify fails, nothing is switched (target still on the privileged credential), run rolled_back, host back to its start, narrow credential deleted, no step-down state recorded | PASS | PASS | rolled_back, ref unchanged, host clean |
| SD16 | fail-injection: a planned file (the certificate) not present: narrow verify fails, nothing is switched (target still on the privileged credential), run rolled_back, host back to its start, narrow credential deleted, no step-down state recorded | PASS | PASS | rolled_back, ref unchanged, host clean |
| SD17 | fail-injection: the web server's configuration broken (helper config-test fails): narrow verify fails, nothing is switched (target still on the privileged credential), run rolled_back, host back to its start, narrow credential deleted, no step-down state recorded | PASS | PASS | rolled_back, ref unchanged, host clean |
| SD18 | fail-injection: key ACL grant removed (control: the narrow account does not need it): verify still passes and the step-down completes (this line is not needed for discovery, config-test or reads by the narrow account) | PASS | PASS | run done; narrow account fully working without it |
| SD19 | apply: hub killed after each of the 8 steps (before the run recorded it); the target's credential reference logs in at every kill; a fresh worker resumes every run to done with the narrow account working | PASS | PASS | 8 of 8 kill points |
| SD20 | LIMIT: no renewal or deployment inside the window (set to 48 hours in this run; clock moved past 7 days): state window_elapsed, a later success is not counted, retire stays refused, target stays on the narrow credential | PASS | PASS | behaves as designed; retire is then unreachable for this host |

## Found by this run and fixed

A real OpenBao and a real Vault answer HTTP 500 when asked to destroy a secret id accessor that is
already gone, and success with an empty body when asked to look up a secret id that is gone. The fake
used in tests answered 400. So if the old secret id disappeared before the grace period ended (its
TTL, an operator, or a hub stopped between the destroy and the clean-up), the previous version was
never dropped and every later rotation of that credential was refused. The rotation now confirms from
the role's accessor list that it is gone, and reads the empty lookup answer as gone (RA11, RA12).

## Fixed after this run

Unit tests only; the lab was not run again, so the rows above show the behaviour on the day.

- SD20: the window no longer ends observation. An unused host stays `observing` (reported as awaiting
  first use) and its first success or failure counts whenever it comes.
- `actions.observation_window_days` now reaches step-down.
- The step-down report no longer counts an unused host as verified.
- Only a renewal or deployment verifies a step-down; a rotation of the narrow credential no longer does.
- An unproven host whose privileged copy expired is reported as `privileged_expired_unverified`, not
  `retired`.

## Found and not fixed

- Replacing a key through the helper drops the plan's POSIX ACL entry (SD05b).
- The credential store has no type for a Linux password, so the run stored it under another type.

## Not proven

- Virtual machines, SELinux enforcing, `requiretty`, directory-managed accounts.
- A PAM stack with added password-quality or history rules.
- A Vault or OpenBao over HTTPS, with a namespace, or sealed or standby.
- The hub's own target lookup for rotation: the harness repeats its SQL.
- A real renewal or deployment job reporting its outcome; a live service reload.
- Rocky 9 sshd penalises repeated failed logins from one address; the container had that switched
  off. A hub that retries a refused login may be blocked for a while.
- Windows (out of scope for 1.9).
