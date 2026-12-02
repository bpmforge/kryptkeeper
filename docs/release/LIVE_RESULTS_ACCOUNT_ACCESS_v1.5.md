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
