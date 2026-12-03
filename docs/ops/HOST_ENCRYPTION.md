# Disk, database, key file and Kubernetes encryption on hosts (preview)

Kryptkeeper 1.6 can report, for each managed host, which volumes are encrypted and how, whether the databases on the
host encrypt their data, how private key files and keystores are protected, and whether a Kubernetes control plane
stores Secrets in plain text. It reads configuration and headers. It does not encrypt, decrypt, rotate or re-key
anything, and it never logs into a database.

This is marked **Preview** in the console. It is proven on fixtures. The lab record for 1.6 is
`docs/release/LIVE_RESULTS_HOST_ENCRYPTION_v1.6.md`; until it shows a pass for a part, treat a finding as a lead to check
on the host, and a clean page as "nothing found in what was read".

Secret managers (Vault, OpenBao) are covered in [VAULT_POSTURE.md](VAULT_POSTURE.md). Azure Key Vault secrets, Google
Secret Manager and EKS, AKS and GKE Secrets encryption are services of the cloud sources in
[CRYPTO_POSTURE.md](CRYPTO_POSTURE.md).

Decisions: D-360 (key file headers), D-361 (no database login), D-362 (ships as 1.6), D-363 (how disks are read),
D-364 (assets), D-365 (findings), D-367 (Kubernetes).

## What you get

- A **Host encryption** page (Crypto estate group, Preview badge) with totals and five tabs: Disks, Databases,
  Key files, Kubernetes and Secret managers.
- An **Encryption** panel on each host's card on the Agents page.
- Volumes, swap, databases and clusters as crypto assets, so `GET /api/v1/crypto/assets?subtype=host-volume` (and
  `host-swap`, `luks-volume-key`, `bitlocker-fvek`, `filevault-volume-key`, `db-postgres`, `db-mysql`, `db-mariadb`,
  `db-mongodb`, `db-mssql`, `db-redis`, `k8s-cluster`), the asset pages, finding exceptions, the CBOM and the
  post-quantum counts work as for keys and certificates. `GET /api/v1/crypto/summary` carries host encryption counts.
- The executive summary and the evidence pack list hosts with unencrypted data volumes, databases with no encryption at
  rest and clusters storing Secrets in plain text.

A fact the reader could not see is shown as **Unknown**, never as **Not encrypted**.

## Limits

- **Preview.** See the lab record above.
- **Agentless targets (from 1.6.1).** An agentless SSH or WinRM scan stores what it reads under a host source of its
  own for that target (named `target: <name>`, in the target's tenant), so the volumes and `disk.*` findings appear on
  the Host Encryption page. There is no per-host card on the Agents page, which lists agents only. SSH gives only what
  any user can read (mounts, swap and the device stack: "encrypted or not" and the layer format); WinRM gives BitLocker
  for an administrator account, or for a standard account that holds the BitLocker namespace grant below. A standard
  account without it gets no volumes and the scan is partial, with "needs an administrator" as the reason; that is
  Unknown, not "not encrypted". A failed or unsupported read stores nothing and keeps what was known.
- **Key files and keystores: agent only** (D-360). Agentless reading would need a new verb in the privilege helper, which
  changes its pinned hash for every install (ROADMAP, Later).
- **SQL Server.** Whether TDE is on needs a login, so it reads Unknown. Its data directory is read from `mssql.conf` on
  Linux only.
- **macOS.** Every internal volume on Apple silicon and T2 Macs is hardware-encrypted whatever FileVault says;
  FileVault decides whether the key is bound to a user password. The key size is not documented by Apple and reads
  Unknown. macOS is agent only, and no Mac was available in the lab: fixtures only.
- **Plain dm-crypt, BitLocker and TrueCrypt layers on Linux** have no readable header; the cipher reads Unknown.
- **Self-encrypting drives on Linux** are not detected. Such a volume shows as unencrypted unless a software layer sits on it.
- **Kubernetes Secret objects** are never read, so their age is not known. The age of the keys is approximated by the
  config file's modification time.
- **Not a remediation tool.** Kryptkeeper reports. You make the change on the host.

## What is read, and what is never read

| Where | Read | Never read or never kept |
|---|---|---|
| Linux, every agent and over SSH | `/proc/self/mountinfo`, `/proc/swaps`, `/sys/class/block/<dev>/` (`dm/uuid`, `dm/name`, `slaves/`, `size`, `removable`). A `dm/uuid` starting `CRYPT-LUKS1-`, `CRYPT-LUKS2-`, `CRYPT-PLAIN-`, `CRYPT-BITLK-` or `CRYPT-TCRYPT-` names the layer. | Network, virtual and overlay file systems are listed as not local and never judged. |
| Linux, root half (opt-in) | The LUKS1 binary header (592 bytes) or the LUKS2 binary header and JSON area (up to the declared header size, at most 4 MiB). Kept: cipher, mode, hash, key size, each active slot's KDF and cost, token types, whether a TPM token needs a PIN, the PCR list. | The key slot area is never read. Every salt, digest, `tpm2-blob`, `tpm2-policy-hash`, `fido2-credential` and `jwe` is dropped. The agent never runs `cryptsetup` or `dmsetup table` (which can print the volume key). |
| Windows | WMI class `Win32_EncryptableVolume`, six calls only: `GetProtectionStatus`, `GetConversionStatus`, `GetEncryptionMethod`, `GetLockStatus`, `GetKeyProtectors`, `GetKeyProtectorType`. Kept: drive, volume type, protection on or suspended, conversion state and percent, method, protector types. | Never `GetKeyProtectorNumericalPassword`, `GetKeyProtectorExternalKey` or `Get-BitLockerVolume`. Protector ids are dropped. No recovery password is ever requested. |
| macOS | `fdesetup status`, `diskutil apfs list -plist` and `diskutil info -plist` per volume. None needs root. | A personal recovery key is not reported (it needs root). |
| Databases | Allowlisted keys from the server's config files: data directory, `pg_tde` preload, MySQL and MariaDB encryption settings and keyring, MongoDB `enableEncryption`, `encryptionKeyFile` and `kmip`, Redis `dir`. Fixed paths such as `/etc/mysql/`, `/etc/my.cnf.d/`, `/etc/mongod.conf`, `/etc/redis/redis.conf` and `postgresql.conf`. | Passwords, connection strings and every key not on the list are dropped while the line is read. A key file named in a config is checked for owner and mode, never opened. No login. |
| Kubernetes control plane (opt-in) | The API server's `--encryption-provider-config` file (from the static pod manifest) or the k3s and RKE2 default path. Kept: resources, each provider in order, KMS API version and plugin name, number of keys, the file's owner, mode and modification time. | Every `secret` value in the file is dropped while parsing. |
| Key files | At most 1 KiB of a file already classified as a private key: the `-----BEGIN` line and the RFC 1421 header lines (`Proc-Type`, `DEK-Info` cipher name). | No base64 line is kept or decoded. The IV is dropped. The algorithm inside a PKCS#8 or OpenSSH encrypted key is not read: Unknown. |
| Keystores | PKCS#12 bag encryption algorithms, MAC algorithm and iteration count, the JKS or JCEKS format, and whether `changeit` or an empty password opened it. | No password, salt or MAC value. |

Every reader parses through an allowlist into a report type that has no field that could hold a salt, a digest, a token
blob, a key, a recovery password or a Kubernetes encryption key. Tests build header images and configs that contain
known marker values and fail if a marker reaches the root half's output, the agent's logs, the upload or the audit
record. The LUKS, Kubernetes, database config and key header parsers have fuzz targets.

## What needs which account

| Platform | What runs | Account |
|---|---|---|
| Linux agent, without opt-in | Mount, swap and device stack; database configs the agent account can read; key file headers the agent can open | The agent's own account. Files it cannot read report `unreadable`. |
| Linux agent, with opt-in | Adds LUKS headers, root-only database configs and the Kubernetes encryption config | One sudoers command for the root half (below). |
| Windows agent | BitLocker over WMI | The service runs as LocalSystem, which can read the class. No opt-in step. |
| Windows, agentless WinRM | The same calls (stored from 1.6.1) | Either a **local administrator** (the built-in Administrator, or another local admin account where `LocalAccountTokenFilterPolicy` is 1; remote UAC otherwise filters its token and WinRM answers 401), or a **standard account** that `docs/ops/windows/Enable-KryptkeeperDiscovery.ps1` has granted Enable Account, Execute Methods and Remote Enable (mask 0x23) on `root\cimv2\Security\MicrosoftVolumeEncryption`. The standard account is not an administrator and its privilege class reads limited. All three bits are needed: with fewer, the read is denied for every volume (or, with 0x21, the volumes are listed but each method is denied and the values read Unknown). Without the grant the scan is partial with no volumes. On Windows Server the BitLocker feature must be installed (one restart) or the namespace does not exist and every read ends "not available on this edition", administrator included. Lab record: `docs/release/LIVE_RESULTS_WINRM_NONADMIN_v1.7.md` (Windows Server 2022, Windows Server 2025, Windows 11). |
| macOS agent | `fdesetup` and `diskutil` | The agent's own account. |
| Linux, agentless SSH | Mounts, swap and device stack (stored from 1.6.1) | Any account that can read `/proc` and `/sys/class/block`. |

## Opt a Linux host in to disk headers, root-only configs and Kubernetes

Steps run on the managed host. The Linux agent must already be installed and enrolled.

1. Set the opt-in in the agent's environment file. Anything other than `true` is off:

   ```
   KRYPTKEEPER_STORAGE_POSTURE=true
   ```

2. Install the sudoers rule. The agent prints it:

   ```bash
   kryptkeeper-agent --generate-storage-sudoers | sudo tee /etc/sudoers.d/kryptkeeper-storage
   sudo chmod 0440 /etc/sudoers.d/kryptkeeper-storage
   sudo visudo -cf /etc/sudoers.d/kryptkeeper-storage
   ```

   If the agent account is not called `kryptkeeper-agent`, add `--user=<name>`. The file holds one rule (plus a commented
   `!requiretty` line for older RHEL and CentOS):

   ```
   kryptkeeper-agent ALL=(root) NOPASSWD: /usr/local/bin/kryptkeeper-agent --storage-headers
   ```

   It has no wildcard. It is separate from the Renewal Autopilot, trust-store and Bluetooth rules and never widens them.

3. Check the agent binary. `/usr/local/bin/kryptkeeper-agent` must be owned by root and **not writable by the agent
   account**; otherwise the rule is a root shell.
4. In the agent's systemd unit set `NoNewPrivileges=false`. The shipped unit sets it to `true`, which blocks sudo.
5. Restart the agent. The next inventory push carries the headers, and the host's Encryption panel changes from
   "Not opted in" to "Collecting".

Databases are found from the host's listening sockets. An unprivileged agent account sees only its own processes in
`ss -ltnp`, so a database run by another account (`postgres`, `mysql`) is not listed at all. To see them, run the
agent with `KRYPTKEEPER_PRIVILEGE_MODE=nopasswd` and the discovery rule from `kryptkeeper-agent --generate-sudoers` (add `--user=<name>` for another account name),
which allows exactly `ss -ltnp`. Without it the Databases tab shows only databases run by the agent account.

The root half takes no arguments, reads no path the hub names, writes nothing and opens no network connection. The
hub cannot turn it on: the opt-in lives in the agent's own settings on the host. To turn it off, remove the line and
restart; delete the sudoers file to remove the privilege itself. Assets already stored stay; a `disabled` or
`not_permitted` report retires nothing.

A host that has not opted in is shown with the steps. Its volumes still say encrypted or not. The cipher, key size,
key derivation and unlock methods stay Unknown, which is not the same as weak or absent.

### Collection status

The console shows a storage status and, on Linux, a headers status for each host.

| Status | Meaning | What to do |
|---|---|---|
| `ok` | Everything on the allowlist that exists was read. Assets no longer present are retired. | Nothing. |
| `partial` | Something could not be read (a device, a config file, a database). What was read is stored; **nothing is retired**. | Read the agent log line `storage posture: status=partial` and check file permissions. |
| `disabled` | The host has not opted in. | Follow the steps above if you want headers. |
| `not_permitted` | Sudo refused the root half: the line is missing, or `NoNewPrivileges=true` blocks sudo. | Steps 2 and 4. |
| `unsupported` | The platform has no reader. | None. |
| `failed` | The reader ran but returned nothing usable. | Read the agent log. |
| `invalid` | The hub refused the block because a field failed validation. The rest of the push was accepted. | Run the same version of agent and hub. |

## Findings

Findings are on `crypto_asset`, so the 1.3 exception flow applies. Only critical and high reach Today. Boot
partitions, removable media and network file systems are never judged. An unknown fact never raises a finding.

| Code | Severity | Raised when | What to do |
|---|---|---|---|
| `disk.unencrypted` | high | A local OS or data volume has no encryption layer. | Encrypt it (LUKS, BitLocker, FileVault), or move the data. Offline encryption of an existing volume needs a maintenance window. |
| `disk.encryption_suspended` | high | BitLocker protection is suspended, or the volume is still converting. | Resume protection, or let the conversion finish. |
| `disk.swap_unencrypted` | medium | Swap on disk is unencrypted on a host that encrypts a volume. Memory, including keys, can reach the disk. | Encrypt swap, or use zram or a swap file on the encrypted volume. zram is not judged. |
| `disk.weak_cipher` | medium | AES-CBC without XTS (BitLocker AES-CBC, LUKS `cbc-essiv`), or a key size under the policy floor. | Re-encrypt with XTS-AES-256. |
| `disk.weak_kdf` | medium | LUKS1, a LUKS2 slot using PBKDF2, or Argon2 memory under `disk_min_argon2_mib`. Offline passphrase guessing is cheap. | Convert LUKS1 to LUKS2, and re-make the slot with Argon2id. |
| `disk.tpm_only_unlock` | low | The only unlock besides a recovery key is a TPM with no PIN. A stolen powered-off device unlocks itself. | Add a PIN, if your standard requires it. Some standards accept TPM-only. |
| `disk.hardware_encryption` | medium | BitLocker uses the drive's own encryption, which Kryptkeeper cannot judge. | Decide whether to trust the drive, or switch to software encryption. |
| `db.unencrypted_at_rest` | high | A database with no native encryption whose data directory is on an unencrypted volume. | Encrypt the volume, or turn on the database's own encryption. |
| `db.key_on_same_host` | medium | Native encryption is on and its key is a file on the same host (MongoDB `encryptionKeyFile`, `keyring_file`, MariaDB `file_key_management`). | Keep the key in a KMS, Vault or KMIP server. |
| `db.partial_encryption` | low | Native encryption is on but redo, undo or binary logs are not. | Turn on the missing settings. |
| `KEYFILE_UNENCRYPTED` | info | A private key file has no passphrase. Normal for a service key. Counted and shown, never sent to Today. | Nothing, unless your standard requires encrypted key files. |
| `KEYFILE_LEGACY_PEM_ENCRYPTION` | medium, high with a DES or 3DES cipher | `Proc-Type: 4,ENCRYPTED`. The legacy format derives its key with one round of MD5. | Re-encrypt as PKCS#8 with a modern cipher. |
| `KEYSTORE_WEAK_PROTECTION` | medium | PKCS#12 with RC2, RC4 or 3DES bags, a MAC under `keystore_min_mac_iterations`, or any JKS or JCEKS file. | Re-create the keystore as PKCS#12 with PBES2 and AES. |
| `KEYSTORE_DEFAULT_PASSWORD` | high | A keystore opened with `changeit` or an empty password. | Change the password. |
| `k8s.secrets_not_encrypted` | high | No encryption config, or `identity` first for `secrets`, or a managed cluster with Secrets encryption off. | Turn on Secrets encryption, preferably with a KMS provider. |
| `k8s.local_key_provider` | medium | `aescbc`, `aesgcm` or `secretbox` first. The key is in a file on the node next to etcd's data. | Use a KMS v2 plugin. |
| `k8s.aescbc_provider` | low | `aescbc` first. The Kubernetes documentation no longer recommends it. | Use `aesgcm` with rotation, or a KMS. |
| `k8s.kms_v1` | low | A `kms` provider with `apiVersion: v1`, deprecated since Kubernetes 1.28. | Move to KMS v2. |
| `k8s.encryption_config_exposed` | high | The encryption config file is readable by anyone but its owner. | `chmod 0600`, and treat the keys as exposed. |

The keyfile and keystore codes are raised on the agent's host report (with the host's other file findings, shown on the
Key files tab), not on crypto assets, and they do not yet take a per-file exception (ROADMAP, Later). A key file that
is readable by other users is already raised by the host scan as `KEY_WORLD_READABLE` and is not repeated.
Findings for Vault, OpenBao and secrets are in [VAULT_POSTURE.md](VAULT_POSTURE.md).

`disk.weak_cipher`, `disk.weak_kdf` and `disk.tpm_only_unlock` need the header, so they appear only for a host that has
opted in (Linux) or for BitLocker.

### The policy

Four tenant crypto-policy fields tune these rules. The server refuses a value outside its range, and a missing or zero
value takes the default.

| Field | Default | Range | Effect |
|---|---|---|---|
| `disk_min_argon2_mib` | 64 | 8 to 8192 | Argon2 memory under this raises `disk.weak_kdf`. |
| `keystore_min_mac_iterations` | 2048 | 100 to 10000000 | A PKCS#12 MAC with fewer iterations raises `KEYSTORE_WEAK_PROTECTION`. |
| `vault_keyring_max_age_days` | 365 | 30 to 3650 | See [VAULT_POSTURE.md](VAULT_POSTURE.md). |
| `secret_require_expiry` | false | true or false | See [VAULT_POSTURE.md](VAULT_POSTURE.md). |

The cipher floor comes from the tenant's crypto profile (AES-256 passes every profile; XTS with a 256-bit key is
AES-128, which `cnsa-2.0` rejects). Read the policy, change the fields and put it back:

```bash
curl -sS "$HUB/api/v1/crypto/policy" -H "Authorization: Bearer $ADMIN_TOKEN" > policy.json
# edit disk_min_argon2_mib or keystore_min_mac_iterations in policy.json, then:
curl -sS -X PUT "$HUB/api/v1/crypto/policy" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d @policy.json
```

## How assets relate

- A volume is a `protected_resource` of subtype `host-volume`; swap is `host-swap`. A volume key (`luks-volume-key`,
  `bitlocker-fvek`, `filevault-volume-key`) `protects` the volume and carries the cipher, key bits and unlock methods.
  Its strength feeds the CBOM and the post-quantum counts (AES-256 is quantum safe, AES-128 weakened).
- A database is `stored_in` its volume. A database on an unencrypted volume with no native encryption is one finding.
- A Kubernetes control plane is a `k8s-cluster` asset. Managed clusters come from the cloud sources.
- A successful pass adds and retires assets. A failed or partial pass retires nothing, so a glitch never makes a weak
  volume look fixed.

## Related

- [VAULT_POSTURE.md](VAULT_POSTURE.md): Vault and OpenBao.
- [CRYPTO_POSTURE.md](CRYPTO_POSTURE.md): the strength policy and the cloud sources.
- [BLUETOOTH_POSTURE.md](BLUETOOTH_POSTURE.md): the same consent-plus-one-sudoers-line pattern.
- [ROADMAP.md](../ROADMAP.md): agentless key file headers, SQL Server TDE, self-encrypting drives.
