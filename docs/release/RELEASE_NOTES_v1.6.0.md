# Kryptkeeper 1.6.0

Kryptkeeper 1.6 adds a preview of **host encryption posture**:
- whether each host's disks are encrypted, and how;
- whether its databases encrypt their data, and where the key is kept;
- which private key files and keystores are weakly protected;
- how Kubernetes encrypts Secrets;
- the seal, audit and key state of Vault and OpenBao servers.

Kryptkeeper never reads a secret value, a key, a salt or a recovery password.

Operator guides: [docs/ops/HOST_ENCRYPTION.md](../ops/HOST_ENCRYPTION.md) and
[docs/ops/VAULT_POSTURE.md](../ops/VAULT_POSTURE.md).

Proof record: [LIVE_RESULTS_HOST_ENCRYPTION_v1.6.md](LIVE_RESULTS_HOST_ENCRYPTION_v1.6.md). It covers a Linux lab VM
with LUKS2, PostgreSQL, MariaDB, k3s and OpenBao, and a Windows Server 2025 VM with BitLocker. The run found two bugs, both fixed in this release (see below). Agentless WinRM
with a non-administrator account was refused by WinRM, so it is untested.

## Added

- **Disks (preview).**
  - **Linux:** volumes and swap, with the device stack under each mount. On a host that opts in (one exact sudoers
    line for `kryptkeeper-agent --storage-headers`), the LUKS1 or LUKS2 header adds the cipher, key size, key
    derivation and unlock methods (passphrase, TPM2, FIDO2, clevis).
  - **Windows:** BitLocker over WMI, from the agent or agentless WinRM.
  - **macOS:** FileVault, from `fdesetup` and `diskutil`.
  - Volumes and their encryption keys are crypto assets, so they show in the CBOM and the post-quantum counts.
- **Databases (preview).** PostgreSQL, MySQL and MariaDB, MongoDB, SQL Server and Redis are found from the host's
  listening sockets. Their config files give native encryption, the key manager and the data directory, which is
  linked to the volume it sits on.
- **Key files (preview, agent only).** The agent reads only the header of each private key file and keystore. It
  reports unencrypted keys, legacy PEM encryption, weak PKCS#12 protection, JKS and JCEKS stores, and the `changeit`
  default password.
- **Kubernetes (preview).** The API server's encryption config is read from a static pod manifest, k3s or RKE2,
  together with its provider order. EKS, AKS and GKE Secrets encryption are read through the cloud sources, if you
  turn that on.
- **Vault and OpenBao source (preview).**
  - **What it reads:** seal and HA status, audit devices, transit key settings and KV version 2 metadata.
  - **How:** an allowlist of methods and paths, with an API token or an AppRole credential.
  - **Cloud sources:** Azure Key Vault and Google Secret Manager now report secret age, expiry and rotation.
- **Host Encryption page** with Disks, Databases, Key files and Kubernetes tabs. The agent page gets an Encryption
  panel, which shows the opt-in steps for a host that has not opted in.
- **Reporting:** `/crypto/summary` gains a `host_encryption` block. A host encryption section appears in the
  executive report and the evidence pack (JSON and PDF).
- **Findings:**
  - `disk.*`: unencrypted, suspended, swap, weak cipher, weak key derivation, TPM-only unlock, hardware encryption;
  - `db.*`: unencrypted at rest, key on the same host, partial encryption;
  - key file and keystore codes;
  - `k8s.*`;
  - `vault.*`, `key.*` and `secret.*`.
  Findings on crypto assets take the usual exceptions.

## Changed

- The tenant crypto policy gains `disk_min_argon2_mib` (64), `keystore_min_mac_iterations` (2048),
  `vault_keyring_max_age_days` (365) and `secret_require_expiry` (false).
- Crypto sources accept the provider `vault`.

## Fixed during the lab run

- **BitLocker on real Windows.** The BitLocker script reused one variable name under two cases, and PowerShell treats
  them as the same variable. Every read after the first volume failed to parse. It is fixed, and a test now rejects
  such clashes.
- **PostgreSQL under a dedicated agent account.** An agent that does not run as root can't see the postmaster's
  working directory, and the config search covered only the cluster named `main`. It now finds every Debian or Ubuntu
  cluster by its config, matched by port and data directory.

## Not in this release

These items are on the [roadmap](../ROADMAP.md):
- Host encryption from agentless scans. They read the volumes, but the hub does not store that read yet, so use the
  agent.
- Live re-runs after the two lab fixes (both proven with a patched build or a unit test), and agentless WinRM with a
  non-administrator account.
- Database encryption read by logging in, including SQL Server TDE.
- Self-encrypting drives on Linux, and checking that recovery keys are escrowed.
- Key file findings with per-file exceptions on agent hosts.
- Vault and OpenBao behind a private CA, and Vault PKI and database engines in the inventory.

## Upgrade notes

- Three migrations, 000401 to 000403, on SQLite and Postgres, each with a rollback. 000403 rebuilds the SQLite
  `crypto_sources` table to allow the `vault` provider.
- Disk headers, root-only configs and the Kubernetes config stay off until a host opts in with
  `KRYPTKEEPER_STORAGE_POSTURE=true` and the line from `kryptkeeper-agent --generate-storage-sudoers`. Also set
  `NoNewPrivileges=false` in the agent's systemd unit.
- To see databases run by other accounts, the agent needs `KRYPTKEEPER_PRIVILEGE_MODE=nopasswd` with the
  `--generate-sudoers` rule, which allows `ss -ltnp`.
