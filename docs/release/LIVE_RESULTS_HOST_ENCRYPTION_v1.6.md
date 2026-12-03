# Live results: host encryption posture (W44-16), v1.6, Linux, Kubernetes and OpenBao

- Date: 2026-12-03
- Commit: b407f381 plus the uncommitted W44 work in the shared checkout at build time (branch feat/v1.6-host-encryption); hub and agent built with `GOOS=linux GOARCH=amd64`.
- Scope: the Linux, Kubernetes and OpenBao lab cases of the W44 proof gate. The Windows BitLocker case is the section "Windows BitLocker" below.
- Environment: one Ubuntu 24.04.5 lab VM (x86_64, 4 CPU, 3 GB RAM, kernel 6.8), reached over SSH. It already ran unrelated containers, which were not touched. Hub: the `kryptkeeper` binary on 127.0.0.1 with SQLite and plain HTTP. Agent: `kryptkeeper-agent` as a dedicated `kkw44agent` user under systemd (`NoNewPrivileges=false`), binary at `/usr/local/bin/kryptkeeper-agent` (the path the sudoers rule names; nothing was there before).
- Versions: cryptsetup 2.7.0, PostgreSQL 16.15, MariaDB 10.11.14, Docker 29.1.3, k3s v1.37.2+k3s1, OpenBao 2.6.6 (`quay.io/openbao/openbao:2.6.6`).
- Harness: `scripts/lab/host-encryption-*.sh` (volumes, hub and agent, query, k8s, bao, leakcheck, teardown). Each is idempotent and re-runnable; everything the lab creates is named `kkw44`. Run order is in the table below. Raw API answers per stage were saved outside the repo.
- Result: **PASS for volumes, swap, MariaDB, Kubernetes, OpenBao and the leak check. One product bug found (PostgreSQL, below): two of the expected PostgreSQL results do not hold for the recommended deployment (a dedicated agent user), and hold only when the agent runs as root.**

## Summary

| Case | Result |
|---|---|
| Linux, agent without the opt-in | PASS |
| Linux, agent with the opt-in: LUKS2 facts and `disk.*` findings | PASS |
| Linux, MariaDB `db.key_on_same_host` | PASS |
| Linux, PostgreSQL on the plain volume `db.unencrypted_at_rest` | **FAIL for a dedicated agent user; PASS when the agent runs as root** |
| Kubernetes, k3s `aescbc` first | PASS |
| Kubernetes, identity first | PASS |
| OpenBao, findings, audit on and off | PASS |
| OpenBao, request paths | PASS |
| Leak check | PASS, 0 hits |
| Teardown | done |

## Linux

Setup (`host-encryption-volumes.sh`): a 256 MiB file on a loop device formatted LUKS2 (`--pbkdf argon2id`, 256 MiB, 4 iterations, 4 lanes; passphrase from a random root-only file), opened, ext4, mounted; a second 256 MiB loop device with plain ext4; a 128 MiB unencrypted swap file. **The VM had no swap before the run** (`swapon --show` empty). PostgreSQL: two clusters (`pg_createcluster`), one with its data directory on each volume, ports 55432 and 55433, the package's `main` cluster dropped. MariaDB: data on the plain volume, port 53306, `file_key_management` with a throwaway key file (`/etc/mysql/kkw44-keys/keyfile`, `0600 mysql:mysql`), `innodb_encrypt_tables=ON`, `innodb_encrypt_log=ON`.

A benchmarked `cryptsetup luksFormat` lowered the Argon2 memory cost to 211 MiB on this 3 GB VM, so the script pins it (`--pbkdf-force-iterations 4`) and the run used a `luksConvertKey` to the same values. The reported cost below is the pinned one.

| Step | Result | Observed |
|---|---|---|
| 5a. Agent without `KRYPTKEEPER_STORAGE_POSTURE` | PASS | Agent log: `headers=disabled volumes=5 swaps=1 databases=0`. Encrypted yes/no correct: the LUKS-backed mount is `host_fde`, the plain data volume, `/` and the boot volumes are `none`. The LUKS key asset has cipher `unknown` and 0 key slots; the volume has an empty cipher and key size 0. Findings: `disk.unencrypted` (high) on the plain data volume and on `/` (os volume), `disk.swap_unencrypted` (medium). |
| 5b. Agent with the opt-in and the sudoers line from `--generate-storage-sudoers --user=kkw44agent` (`/etc/sudoers.d/kkw44-storage`, `visudo -cf` OK) | PASS | Agent log: `headers=ok`. LUKS2 volume: cipher `aes-xts-plain64`, key 512 bits, sector 512, one slot `argon2id` with `m=262144KiB`, `t=4`, `p=4` (`kdf_argon2_min_memory_kib` 262144), one digest, unlock `passphrase`. No `disk.weak_kdf`, no `disk.weak_cipher`. `disk.unencrypted` on the plain volume, `disk.swap_unencrypted` on the swap file. |
| 5b. MariaDB | PASS | `db-mariadb` asset: data dir `/srv/kkw44/plain/mysql`, key manager `file_on_host`, key file path, mode `0600` and owner `mysql` (stat only), native encryption `partial` with `unencrypted: ["temp"]` (`innodb_encrypt_temporary_tables` is off), volume `none`. Findings `db.key_on_same_host` (medium) and `db.partial_encryption` (low). |
| 5b. PostgreSQL, dedicated agent user | **FAIL** (fixed after the run; not re-run live) | Both clusters report native encryption `unknown`, key manager `unknown`, `unknown_reason: "no config file found"`, no data directory, no volume link. **No `db.unencrypted_at_rest` for the Postgres on the plain volume.** See the bug. |
| 5b. PostgreSQL, agent as root (`host-encryption-hub.sh agent root`) | PASS | Cluster on the plain volume: data dir `/srv/kkw44/plain/pg`, native `off`, volume `none`, `db.unencrypted_at_rest` (high). Cluster on the LUKS volume: data dir `/srv/kkw44/enc/pg`, volume `host_fde`, no finding. |

Without a privileged `ss`, even the MariaDB listener is not seen by a dedicated user: the first opt-in run reported `databases=0`. The runs above that found MariaDB used a second sudoers line, `kkw44agent ALL=(root) NOPASSWD: /usr/bin/ss -ltnp`, with `KRYPTKEEPER_PRIVILEGE_MODE=nopasswd` (`host-encryption-hub.sh agent optin-ss`). The storage sudoers line alone does not give the agent a view of other users' listeners. Whether the design intends that is an open question for the lead (see the bug).

## Product bug: PostgreSQL facts need a root agent

Command: `host-encryption-hub.sh agent optin-ss`, two Debian-style clusters named `kkw44enc` and `kkw44plain` (created with `pg_createcluster -d <dir>`), postmaster uid `postgres`, agent uid `kkw44agent`. Expected (design Part 2 and the proof gate): data directory from the postmaster's working directory, or `data_directory` from `postgresql.conf`; the Postgres on the plain volume raises `db.unencrypted_at_rest`. Got: both PostgreSQL assets `native_encryption: unknown`, `unknown_reason: no config file found`, no `data_dir`, no finding. The saved asset JSON (stage `c-optin`) has the two `db-postgres` rows; stage `d-optin-root` shows the same two rows resolved when the agent runs as root.

Causes, from the code and checked on the VM:

1. **Working directory unreadable.** `readlink /proc/<postmaster pid>/cwd` as `kkw44agent` returns `Permission denied`, so the listener's `Cwd` is empty and `/postgresql.auto.conf` in the data directory is never read (`internal/hostcrypto/database.go`, `postgres`).
2. **The fixed config glob does not cover other cluster names.** `postgresConfGlobs` is `/etc/postgresql/*/main/postgresql.conf` and `/var/lib/pgsql/*/data/postgresql.conf`. On Debian and Ubuntu every additional cluster lives in `/etc/postgresql/<version>/<name>/`, and `/etc/postgresql/16/kkw44plain/postgresql.conf` was world-readable to the agent user. A glob `/etc/postgresql/*/*/postgresql.conf` with the existing `port` and `data_directory` matching in `instanceMatches` would have resolved both clusters without a working directory.

**Fix (after the run).** The glob is now `/etc/postgresql/*/*/postgresql.conf`, with matching by `port` and `data_directory` unchanged; `TestPostgresNamedCluster` covers a named cluster with no readable working directory. The lab VM was already torn down, so this step was not re-run live and stays FAIL here. The listener gap (an unprivileged agent cannot see another account's sockets in `ss -ltnp`) is now documented in `docs/ops/HOST_ENCRYPTION.md`: database discovery needs `KRYPTKEEPER_PRIVILEGE_MODE=nopasswd` and the `--generate-sudoers` rule.
3. **Listener visibility** (above): without root-level `ss -ltnp` the sweep does not see another user's process at all.

For the lead: the result is a false negative (a database on an unencrypted volume reads `unknown`, nothing raised), so it matters for the recommended dedicated-user deployment. The fix is in product code and was not made here.

## Kubernetes (k3s)

Install: `curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION=v1.37.2+k3s1 sh -s - --secrets-encryption --disable traefik --disable servicelb --disable metrics-server`. The install script is a third-party download run as root on a VM we own, accepted for this lab. traefik and servicelb are off so the VM's ports 80 and 443 stay free; the encryption settings are k3s's own defaults. k3s's own encryption file (`/var/lib/rancher/k3s/server/cred/encryption-config.json`) was `0600 root:root`, and the `cred` directory `0700`.

| Step | Result | Observed |
|---|---|---|
| 7a. `--secrets-encryption` default | PASS | `k8s-cluster` asset "control plane (k3s)": providers `aescbc`, `identity`, first provider `aescbc`, `secrets_covered: true`, one key, owner `root`, mode `0600`. Findings `k8s.local_key_provider` (medium) and `k8s.aescbc_provider` (low). No `k8s.encryption_config_exposed` at `0600`. |
| 7b. File mode check | PASS | With the file temporarily `chmod 0644` the same run adds `k8s.encryption_config_exposed` (high); the mode was set back to `0600` at once. |
| 7c. Identity first | PASS | `k3s secrets-encrypt disable` then `systemctl restart k3s`, per the k3s `secrets-encrypt` documentation (https://docs.k3s.io/cli/secrets-encrypt). The config then lists `identity` first, `aescbc` second; the asset shows `secrets_first_provider: identity`. `k8s.secrets_not_encrypted` (high, today) is raised; the two aescbc findings are gone. |

## OpenBao

Container `kkw44-bao` from `quay.io/openbao/openbao:2.6.6`, file storage, TLS from a lab CA (installed as `/usr/local/share/ca-certificates/kkw44-bao.crt` for the run and removed at teardown), `operator init -key-shares=1 -key-threshold=1`, unsealed, KV v2 at `secret/`, transit at `transit/`, two KV secrets with random throwaway values, one transit key `kkw44-key` with `exportable=true`, a file audit device, and the policy `docs/ops/policies/vault-posture.hcl` with `KV_MOUNT=secret` and `TRANSIT_MOUNT=transit` on a 24 hour token with no other policy (`-no-default-policy`). The token is stored in the hub as an `api_token` outbound credential (`{"token": ...}`) and a `vault` source (`kv_mounts: [secret]`, `transit_mounts: [transit]`, `max_secrets: 100`) points at `https://kkw44-bao:8200`.

| Step | Result | Observed |
|---|---|---|
| 8a. Run with audit on | PASS | Source status `ok`, 4 assets: `vault-server`, two `vault-kv2-secret`, `vault-transit-key`. Server asset: seal type `shamir`, shares 1, threshold 1, storage `file`, version 2.6.6, 1 audit device (type `file`), keyring term 1. Findings `vault.single_unseal_share` (high, today), `key.exportable` (medium) and `key.rotation_disabled` (medium, the key has no auto rotation). **No `vault.audit_disabled`.** |
| 8b. Audit disabled, source run again | PASS | The server asset shows 0 audit devices; `vault.audit_disabled` (high, today) appears next to the other findings. |
| 8c. Request paths | PASS | From the OpenBao audit log, requests made with the posture token: `LIST secret/metadata/`, `LIST secret/metadata/kkw44/`, `GET secret/metadata/kkw44/app1`, `GET secret/metadata/kkw44/app2`, `GET sys/audit`, `GET sys/key-status`, `GET sys/mounts`, `GET sys/rotate/config`, `LIST transit/keys/`, `GET transit/keys/kkw44-key`. All are on the allowed list. **No `data/`, `export`, `backup`, `encrypt` or `decrypt` path was requested** (also checked by a search of the whole log). The list is in the saved file `bao-request-paths.txt`. `sys/seal-status` does not appear: it is an unauthenticated request that OpenBao does not write to its audit log; the server's seal facts in the asset show the call was made. |

Not provable live here, as the design anticipated: **age findings.** The KV metadata `created_time` cannot be back-dated through the API, and the tenant policy `secret_max_age_days` has a minimum of 7 days (`vault_keyring_max_age_days` 30), so `secret.stale` and `vault.keyring_not_rotated` were proven by fixtures only.

Notes about the run, not failures:

- OpenBao 2.7.0 removed the `file` storage backend (it was deprecated in 2.6.0); 2.7.3 refuses to start with `unknown storage type file`. The lab uses 2.6.6.
- OpenBao 2.6 refuses to enable or disable audit devices over the API unless the server config sets `unsafe_allow_api_audit_creation = true`; the lab config sets it so the audit step can run through the API.
- The hub's egress guard refuses loopback addresses (`egress: destination blocked: 127.0.0.1`), by design. The lab name `kkw44-bao` therefore resolves to the container's private bridge address through the VM's hosts file (the line is removed at teardown). The first source run failed with error class `unreachable` before this was changed.
- `server_kind` is `unknown` for OpenBao 2.6.6: its seal-status version is the bare `2.6.6`, and the collector reports a bare 2.x as unknown on purpose.
- An `account.orphaned` (low) finding showed up in the summary of the final run. It is not from the encryption collectors and was not investigated.

## Leak check

`host-encryption-leakcheck.sh` ran as root after every stage had run, and again after the last query. Needles (58 forms of 16 values): the LUKS header JSON metadata (every `salt` and `digest` string, dumped with `cryptsetup luksDump --dump-json-metadata` into a root-only temp file), the LUKS passphrase, the MariaDB key file line and key, the k3s `aescbc` key, the two OpenBao secret values, the unseal key (base64 and hex), the root token, the posture token, the agent token, the enrolment secret and the hub API token. Each is searched as the exact string, in base64 and in hex, and for base64 values as the decoded bytes in raw and hex form. Targets (141 files, 6.1 MiB): the hub's SQLite database and its write-ahead log, the hub and agent logs (journal), the sudo log lines, and every saved API answer (assets, per-asset detail, findings, summary, sources, agents). A control value planted in a scratch file was found, so the search works.

**Result: 0 hits.** The temp dump and all secret files were deleted at teardown (shredded).

## Windows BitLocker

- Date: 2026-12-03. Environment: one Windows Server 2025 Standard lab VM (build 26100, domain member, no TPM), reached over WinRM (HTTP 5985, sealed NTLM, local administrator). Hub: the `kryptkeeper` binary on the operator's Mac, SQLite, throwaway data dir. Windows agent: `GOOS=windows GOARCH=amd64` build run as `SYSTEM` from a scheduled task (the agent only accepts plain HTTP to loopback, so a port proxy on the VM pointed 127.0.0.1 at the hub for the run).
- Setup: one temporary 2 GB data disk added to the VM, GPT, NTFS label `KKW44`, drive `K:`; `Enable-BitLocker -EncryptionMethod XtsAes128 -RecoveryPasswordProtector -UsedSpaceOnly`. The BitLocker Windows feature was **not installed** on the VM and had to be added (one restart). `C:` was never touched; it has no BitLocker (feature absent, then installed and decrypted, protection off).
- Harness: `scripts/lab/host-encryption-windows.sh` (setup, status, recovery-to, teardown). The read tests used scratch Go programs (never committed) that call the product's own `ReadAgentlessWinStorage`, `hostcrypto.CollectBitLocker` and the Windows agent.
- Result: **FAIL as shipped. One product bug (below) makes every BitLocker read fail on real Windows. With a one-line fix applied at build time only, every expected result holds. Agentless results never reach the hub (second finding).**

| Step | Result | Observed |
|---|---|---|
| 0. BitLocker feature absent: agentless read | PASS | Script prints `ERR nonamespace`; report `unsupported`, "BitLocker is not available on this edition". |
| 1. Agentless WinRM, local administrator, product script as shipped | **FAIL** | Report `failed`, "BitLocker status could not be read". Raw output has the tab separators replaced (see bug), so the parser refuses it. |
| 1b. Same, with the fix | PASS | `status ok`. `C:` os, encryption `none`. `K:` data, `host_fde`, format `bitlocker`, cipher `xts-aes-128`, key 128 bits, protection on, `fully_encrypted` 100%, not locked, unlock `recovery_key` (protector types only; no ids). |
| 2. Non-administrator (local user in Remote Management Users) | FAIL against the doc | WinRM refuses to open the shell at all: `HTTP 500: Access is denied` (WS-Man Create). The product reports `failed`, "BitLocker command did not run", no volumes. It is not "not encrypted", but it is also not the documented "every volume Unknown with a reason". The script's own `denied` branch could not be exercised: running it as that user needed the batch-logon right, which was not granted (lab security policy left alone). |
| 3. Windows agent as LocalSystem, as shipped | **FAIL** | Agent log: `storage posture: status=failed volumes=0`; the hub shows no volume assets. Same script, same bug. |
| 3b. Windows agent, with the fix | PASS | `status=ok volumes=2`. Hub assets: `host-volume C:` (`none`), `host-volume K:` (`host_fde`), `bitlocker-fvek` for the K: volume (xts-aes-128, 128 bits, `key_slot_count` 0, unlock `recovery_key`). |
| 4. Findings (agent with the fix) | PASS | One finding: `disk.unencrypted` (high) on the `C:` os volume, which truly has no encryption. Nothing for `K:`: no `disk.weak_cipher`, no `disk.encryption_suspended`. Summary: 2 volumes, 1 encrypted, 1 unencrypted, 0 unknown. |
| 5. Leak check | PASS, 0 hits | The recovery password was read once into a root-only file on the operator machine. Searched, as text with and without dashes, hex, base64 and UTF-16: the hub SQLite file, its `-wal` and `-shm`, the hub log, the saved API answers (assets, findings, summary, agents), the agent log, the file server log: 12 files, 5.9 MB. A control copy planted in a scratch file was found. File deleted afterwards. |
| 6. Teardown | done | See below. |

### Product bug: `$t` overwrites `$T` in `BitLockerScript`

PowerShell variables are case-insensitive. The script sets `$T=[char]9` (the tab) and later, inside the volume loop, `$t=@()` (the protector type list). From the first volume on, `-join $T` and `'KKBL'+$T+'END'` use the list as the separator. Real output (control characters shown as nothing): `KKBLVC:\\?\Volume{...}\000000-0` for `C:` (empty list, empty separator) and `KKBL3V3K:3...` for `K:` (the separator is the protector type `3`), then `KKBL3END`. `ParseBitLocker` is right to refuse it, so the report is `failed`. Unit tests cannot see this off Windows.

Proposed fix, in `internal/hostcrypto/bitlocker.go`: rename the list, `$t=@()` to `$pt=@()`, `$t+=` to `$pt+=`, and `$tl=$t -join ','` to `$tl=$pt -join ','`. That exact change, applied only through a build overlay, produced every PASS marked "with the fix" above. A test should assert that no variable name in the script equals another ignoring case. No product code was changed.

**Fix (after the run).** That rename is now in `internal/hostcrypto/bitlocker.go`, with `TestBitLockerScriptVariableCase` failing on any two script variables that differ only by case. The committed script is byte-for-byte the overlay used for the "with the fix" rows; the VM was torn down, so the shipped build was not re-run.

### Other findings

1. **The hub does not ingest the agentless storage read.** `ReadAgentlessWinStorage` (and the SSH one) store the report in `AgentlessScanResult.Storage`, which is tagged `json:"-"` and read nowhere; `winrm_discovery.go` never uses it. A WinRM discovery target therefore produces no volume assets and no findings; only the agent push (`recordStorage`) does. `docs/ops/HOST_ENCRYPTION.md` presents agentless WinRM as a supported path. Steps 4 and 5 were proven through the agent for that reason.
2. **A non-administrator cannot use agentless WinRM at all** (step 2), so the "Unknown with the reason" row in `HOST_ENCRYPTION.md` is not what happens, and `WINRM_ENABLEMENT.md` ("discovery needs only a standard user") did not hold for a standard local user on this host. It may hold with a customised WinRS or session configuration; not tried.
3. The recovery password appeared once in the operator's console, because `Enable-BitLocker ... | Out-Null` does not hide the host-stream message that PowerShell prints. It belonged to the throwaway 2 GB disk, destroyed at teardown. The harness script uses `*>$null`.

### Teardown

The test disk was wiped (`Clear-Disk`), taken offline, the BitLocker feature uninstalled, the VM shut down, the disk detached and its volume deleted from the storage, and the VM started again. Compared with the config recorded before the run: identical. The VM's disk list and drive letters are as before; the BitLocker feature is back to `Available`. The agent task, port proxy, scratch directory on the VM and the temporary local user were removed. The local hub, file server and scratch data dir were stopped and deleted. No other VM was touched.

## Not proven

- **Windows BitLocker:** run (section above); fails as shipped until the `$t`/`$T` fix, and agentless WinRM results are not ingested by the hub. Not run: the Windows service wrapper, an unencrypted-with-TPM or hardware-encrypted drive, a locked or suspended volume, BitLocker To Go on removable media, and a non-administrator account that WinRM does admit.
- **macOS:** fixtures only; there is no Mac under management in the lab.
- **Self-encrypting drives**, and real EKS, AKS, GKE, Azure Key Vault and Google Secret Manager accounts: not run (they need accounts or hardware).
- A k3s control plane with etcd instead of the default SQLite datastore, and RKE2 or a kubeadm static pod manifest: not run. The encryption config path was the k3s default.
- LUKS1, TPM2, FIDO2 and clevis unlock methods, plain dm-crypt and BitLocker-on-Linux: not run (fixtures).
- MySQL, MongoDB, SQL Server and Redis on a real host.
- Vault itself (HashiCorp); only OpenBao was run. Auto-unseal servers and AppRole login were not run.
- Age-based findings (above) and the Postgres cluster named `main`; the latter is the one case the config glob already covers, and it was not run.

## Teardown

`scripts/lab/host-encryption-teardown.sh` ran at the end and was re-run after two gaps were found in it and fixed (a second OpenBao image tag, the service accounts and `/etc/rancher` that the packages and k3s leave behind). Done:

- Agent and hub units stopped and removed, `kkw44-storage` and `kkw44-ss` sudoers files removed, the agent binary removed, the `kkw44agent` user removed.
- k3s removed with its own uninstall script; `/etc/rancher` removed.
- The `kkw44-bao` container and the OpenBao images the lab pulled removed; the CA trust entry and the hosts line removed.
- PostgreSQL clusters dropped; the `postgresql*` and `mariadb*` packages **purged** (not left installed); the `postgres`, `mysql` and `_galera` accounts removed. Dependency libraries the packages pulled in were left in place (about 30 packages); no `autoremove` was run.
- Swap file off, volumes unmounted, `kkw44-enc` closed, loop devices detached, `/srv/kkw44` removed after the secret files were shredded.
- Compared with the state recorded before the run: the same containers (`Up` 5 weeks, unchanged), the same listening ports, no loop devices, no swap, an empty `/srv` and `/usr/local/bin`, the original `sudoers.d`, hosts file and trusted CA directory. The unrelated containers and images were never stopped, removed or pruned.
