# Live results: account access proof (W43-16), v1.5

- Date: 2026-12-02
- Commit: first run on a3d70590; final run on the commit after it that fixes the plan's ACL rule (branch feat/v1.5-bluetooth-access; the hub binary is built from the tree)
- Environment: podman containers on the M4 (linux/arm64), project `kk-w43-acct`. **Not lab VMs.** Two hardened hosts (`web1`, `web2`: Ubuntu 24.04, sshd with PermitRootLogin no and key-only login, `Defaults requiretty`, nginx master as root, key `root:600`) and a hub built from this checkout. A run on real lab VMs stays on docs/ROADMAP.md.
- Harness: `tests/live/account-access/run.sh` (with `compose.yaml`, `Dockerfile.host`). Run it with `bash tests/live/account-access/run.sh`; `KK_ACCT_KEEP=1` keeps the stack. Keys are generated per run, nothing is committed, cleanup removes only this run's containers, network and tagged images.
- Result: **all steps PASS on the final run.** The first run failed step 4a on a product bug, fixed before the final run (below).

## Steps

| Step | Result | Observed |
|---|---|---|
| 1. `wide` (kkroot, NOPASSWD: ALL) on web1 and web2, preflight and scan | PASS | Both preflights ok; scans completed. Account list row: host_count 2, item_count 115, top class `sudo_all`. Detail: both hosts `sudo_all`, mode nopasswd, items include `/etc/nginx/ssl/web.crt`, `/etc/nginx/ssl/web.key` (and the system CA bundle). Findings `account.standing_superuser` and `account.broader_than_needed`. |
| 2. `boot` marked bootstrap (1 day), web2 pointed at it, retired with DELETE | PASS | State active then retired, row kept. No `standing_superuser` for `boot` inside its window. After retire: web2 `blocked.kind` CREDENTIAL_EXPIRED on GET and list; scan job failed; target preflight HTTP 503 "bootstrap credential expired"; hub log carries the refusal. `account.bootstrap_not_disabled` raised, cleared by `POST source-disabled`. Audit has `credential.bootstrap_set`, `credential.bootstrap_retired`, `credential.source_disabled_confirmed` (one each). |
| 3. Privilege plan snapshot, md, json, csv | PASS | `X-Plan-SHA256` on md and json equals the record hash; json body and md text carry the same hash; web1 proposes class `helper` for account `kk-web1`; commands include `kk-web1 ALL=(root) NOPASSWD: /usr/local/sbin/kryptkeeper-helper`; no `chown`; no private key bytes or PRIVATE KEY marker in the plan or access responses. |
| 4a. Apply web1's plan by hand | PASS | Every plan command applied as written (account, helper install, hash check, drop-in, visudo, helper config-test, helper reload). The first run's `setfacl` failure is fixed: see below. |
| 4b. Credential `narrow` (kk-web1, helper mode), preflight, scan | PASS | Plan's pinned helper hash equals the bundle helper. Preflight ok for scan, and for scan+install with auto_renew (rows ssh_auth, sudo_present, requiretty, helper_present, helper_sha, verb:list/stat/read-cert/listeners all ok). Scan completed; recorded class `helper`, 113 items. |
| 4c. `account.broader_than_needed` for `narrow` | PASS | `narrow` findings are empty. |
| 4d. Renewal through the helper account | PASS | `installed_verified`, served fingerprint changed to the new one, key still `root:600`. No dry-run API exists in the target handlers, so a real renewal was run. |
| 5. Secret grep | PASS | None of the three private keys' lines appear in the hub log, the audit rows, the account list or detail responses, the preflight body, or the hub data directory (7 files, 6.3 MiB, database file included). |

## Product bug found

**Fixed: the plan named a service user that does not exist.** On the first run the scan's process name (`nginx`) was used as an account, so the plan emitted `sudo setfacl -m u:nginx:r ...`, which fails on Debian and Ubuntu (no `nginx` account; the master runs as root, workers as `www-data`). The plan now uses the uid the scan saw for the process (no ACL when that is root, guidance instead of a guessed account when no process was seen). On the final run web1's key is read by the root master, so no ACL is proposed and every command applied.

Noted, not failures: the system CA bundle (`/etc/ssl/certs/ca-certificates.crt`) contributes about 110 certificate items per host, which swamps the plan item tables; and `account.broader_than_needed` fires on `wide` and on an in-window `boot` because the plan proposes `helper` for those hosts.

## Not proven

- Real lab VMs, other distributions, SELinux/AppArmor, real `sudo` password policies, systemd (the container uses a systemctl shim for nginx reload).
- A sudo password never reaches the hub in this run (all accounts are NOPASSWD or helper), so the "no sudo password in logs" half of step 5 was not exercised.
- Automatic expiry by clock: the bootstrap credential was retired early through the DELETE route (same code path per the API description), not by waiting for the expiry job.
- The proposed-class plan for the Windows and Kubernetes platforms.
- An ACL command on a host whose service reads its key as a non-root uid (covered by unit tests only).

## W45-15: run on lab virtual machines

- Date: 2026-12-03. Hub built from the tree at aca66ad6 (branch feat/v1.7-scheduled-scans), run as a local process with a throwaway SQLite database, reaching the hosts over ssh.
- Environment: **two real virtual machines**, created for the run and destroyed after it: an Ubuntu 24.04 cloud-image VM (systemd 255) and a Rocky Linux 9.9 cloud-image VM (systemd 252, **SELinux enforcing**). Both: sshd with PermitRootLogin no and key-only login, `Defaults requiretty`, the distribution's own nginx unit (master as root, key `root:600`), real sudo. No systemctl shim.
- Harness: `tests/live/account-access/run-vm.sh` with `vm-host-setup.sh` (`KK_VM1` and `KK_VM2` name the two hosts; nothing is committed). The same five steps as the container run, plus 2b (expiry job), a sudo-password account and its leak check, an SELinux check, and the plan applied on both distributions.
- Result: every step PASS except two, both explained below. The run was done twice: the first run's failures were harness defects (a poll that parsed the wrong response, ssh banner noise in a captured hash, and the sudo password passed on the operator's own command line, which sudo then logged and the leak check correctly found). They were fixed in the script. The applied-state assertion for the Rocky host was fixed after the last run, and its value (installed helper hash equal to the plan's) was checked by hand from the saved output. The script was not re-run end to end after those last two edits.

| Step | Result | Observed |
|---|---|---|
| 1. `wide` on both VMs, preflight and scan | PASS | Both preflights ok, scans completed, `sudo_all` on both, nginx certificate and key items listed, `account.standing_superuser` raised. |
| 2. `boot` retired early (DELETE) | PASS | As in the container run: Blocked `CREDENTIAL_EXPIRED`, scan failed, preflight 503, `account.bootstrap_not_disabled` raised then cleared by `source-disabled`. |
| 2b. Automatic expiry by the hub's expiry job | PASS, **time-shifted** | The minimum window is 1 day (the API accepts 1 to 30), so it cannot be waited out. A credential marked bootstrap for 1 day had its `bootstrap_expires_at` row set two hours into the past directly in the database. Use was refused at once (HTTP 503, before any sweep); within the scheduler's next tick the hub moved the state to `expired` with no API call, overwrote the stored secret, Blocked the target `CREDENTIAL_EXPIRED` and wrote `credential.bootstrap_expired`. The clock-driven part (that a real 24 h elapses) is not observed; the job's action on an elapsed row is. |
| 3. Privilege plan snapshot | PASS | Hash header, json and md agree; both hosts (Ubuntu and Rocky) propose class `helper` with the helper sudoers line; no key bytes. |
| 4. Plan applied by hand on each host with real sudo, credential `narrow`, preflight, renewal | PASS on both (Ubuntu and Rocky) | Every plan command applied as written under real sudo (Rocky: `useradd`, visudo, helper under SELinux). Preflight rows all ok including verbs `install`, `config-test`, `reload`. Scan recorded class `helper`; `account.broader_than_needed` did not fire. Renewal returned `installed_verified`, the served fingerprint changed, nginx was reloaded by **real systemd** (unit journal shows the reload), key still `root:600`. On Rocky the installed files carry `httpd_config_t` and the audit log showed **0 AVC denials**. |
| 5a. Sudo password account `pw` (sudo with password, no NOPASSWD) | PASS | Preflight (row `password`) ok; scan completed; recorded mode `password`, class `sudo_all`. A credential with `sudo_mode none` plus a per-scan `jit_sudo_password` also scanned to completion. |
| 5b. Sudo password leak check | PASS | The right and the wrong password appear in no hub log line, audit row, access/scan/target/credential response, hub data file (database included), VM journal or `/var/log` file on either VM. |
| 5c. Wrong per-scan sudo password | **FAIL** | The scan job stayed `running` for the whole 150 s wait and never reached `failed`. |
| 5d. Key bytes | PASS | No private key line or PRIVATE KEY marker in hub log, audit, responses or the data directory. |

## Bugs found (not fixed here)

1. **A scan with a wrong just-in-time sudo password never ends.** The job stays `running` instead of failing; the database showed it unfinished with no completion time. Expect a clean `failed` with a fixed, non-secret message.
2. **Audit append fails for crypto sources on SQLite.** The hub log shows repeated `audit append failed: ... CHECK constraint failed: actor_type IN ('user','api_key','system','agent','workload')` from the crypto-source scheduler (8 lines in one run), so those audit rows are lost. The actor type it writes is not in the allowed set.
3. Noted: `sudo_mode password` and `none` accept a missing stored password only as `none` plus a per-scan password; the account guide does not say that password mode without a stored password is refused.

## Still not proven

- Waiting out a real bootstrap window (needs 24 h); only the job's action on an elapsed row.
- AppArmor; a distribution other than Ubuntu 24.04 and Rocky 9.9; Windows and Kubernetes plans.
- An ACL command on a host whose service reads its key as a non-root uid.
- An end-to-end re-run of the script after its last two edits.

### After the VM run (lead note)

The wrong just-in-time sudo password case was fixed from the code (a single `sudo -v` check before the scan, failing with `sudo_auth_failed`), but the hang itself was not reproduced, so the fix is covered by unit tests only. A live re-run of that case is still open.
