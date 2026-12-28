# Vault and OpenBao posture (preview)

Kryptkeeper 1.6 can connect to a HashiCorp Vault or OpenBao server as a crypto source and report how it is sealed, how
its keyring ages, whether it audits, how old each KV v2 secret is and how each transit key rotates. It reads metadata.
It never reads a secret value, takes a key out of the server, encrypts, decrypts or changes anything.

This is marked **Preview**. The collector is tested against recorded responses that follow the published API reference;
it has not been proven against a live server until `docs/release/LIVE_RESULTS_HOST_ENCRYPTION_v1.6.md` says so. Treat a
finding as a lead to check on the server.

Vault and OpenBao share one API, so one provider (`vault`) covers both. The server's version string says which it is;
when it does not, the page shows "unknown" rather than guessing.

Decisions: D-366 (the source and its calls), D-364 (assets), D-365 (findings), D-339 (a source is pinned to one identity).
The page that shows the result is described in [HOST_ENCRYPTION.md](HOST_ENCRYPTION.md).

## Create the credential

A source needs a stored credential (Credentials page, or `POST /api/v1/credentials`). There is no ambient identity to fall
back on. Two forms work, and both are held in the outbound credential store:

| Credential type | Payload | Use |
|---|---|---|
| `api_token` | The bare token string, or JSON `{"token": "<token>"}` | A token that carries the policy below. |
| `cloud_iam` | JSON `{"token": "<token>"}`, or `{"client_id": "<role id>", "client_secret": "<secret id>"}` | AppRole: the source logs in with the role id and secret id and uses the token it gets. |

For AppRole, create the role with the policy below and short token TTLs. The source never revokes the token it receives
(revoking is a write it does not make), so the TTL ends it. A credential may also be a reference to an external secret
manager (credential sources); it is resolved on each run.

Use a token or role that holds only the published policy. A token that can read more is not harmed by this source, but it
widens what a leak of the credential allows.

## The policy

`docs/ops/policies/vault-posture.hcl` is the policy to attach. It grants:

| Path | Capability | Why |
|---|---|---|
| `sys/key-status` | read | Keyring term and install time |
| `sys/rotate/config` | read | Automatic keyring rotation |
| `sys/audit` | read, sudo | Number and types of audit devices. It is on the root-protected list, so `read` alone is refused. |
| `sys/mounts` | read | Find the KV and transit mounts |
| `<kv>/metadata/*` | read, list | KV v2 secret metadata only |
| `<transit>/keys` | list | Transit key names |
| `<transit>/keys/+` | read | One key's metadata. `+` matches one segment, so nothing below a key is granted. |

It has no `<kv>/data/` path, no transit `export`, `backup`, `encrypt`, `decrypt`, `sign`, `hmac` or `rewrap`, and no create,
update, delete or patch. Replace `KV_MOUNT` and `TRANSIT_MOUNT` with your mounts, and repeat the blocks per mount.
`sys/seal-status` and the AppRole login need no policy line.

If you would rather give no `sudo`, delete the `sys/audit` block. The audit device count then reads Unknown and the
"no audit device" finding is not raised for that server. Any optional read the server refuses is recorded as Unknown, not
as a failure.

## Create the source

Console: Crypto sources, **Add source**, provider **Vault or OpenBao**. API: `POST /api/v1/crypto/sources`.

| Field | Meaning |
|---|---|
| `endpoint_url` | A bare `https` address such as `https://vault.example.com:8200`: no path, query or user. There is no `http` exception, because the token is sent in a header. Redirects are refused. The server's certificate is checked against the system trust store (a private CA bundle per source is a ROADMAP row). |
| `credential_ref` | The credential above. Required. |
| `scope.kv_mounts` | KV v2 mounts to read. Empty: every KV mount `sys/mounts` shows. |
| `scope.transit_mounts` | Transit mounts to read. Empty: every transit mount. |
| `scope.path_prefixes` | Read only secrets under these prefixes (for example `prod/`). Keep the policy's paths in step. |
| `scope.max_secrets` | The most KV secrets to read. Default 10000, at most 200000. |
| `scope.services` | `server`, `kv`, `transit`. None ticked means all three. |
| `schedule_minutes` | 15 to 10080. Default 360. |

Mounts and prefixes are plain paths. `sys`, `auth`, `identity` and `cubbyhole` are refused as mounts, dot segments are
refused, and a mount whose name contains an operation word (`export`, `data`, `keys`, `metadata`, `encrypt` and others)
is never used, so a hostile mount name cannot turn a read into another call.

The source is pinned to the server's host and port, so a credential is not sent to a different server after an edit.
If you set `cloud_identity`, it must equal that host.

Hitting the cap ends the KV read as **partial**: what was read is stored and nothing is retired. Raise the cap or narrow
the prefixes.

## What is called

Every request goes through one allowlist that matches by position, so a path outside it cannot leave the process
however a mount or name is spelled. The collector sends nothing else.

| Request | Kept |
|---|---|
| `GET sys/seal-status` (no token) | Seal type (`shamir`, `awskms`, `azurekeyvault`, `gcpckms`, `transit`, `pkcs11`, `kmip`, others), sealed, initialized, threshold and shares, version, storage type, cluster id |
| `POST auth/approle/login` (only for AppRole) | The token. Nothing else. |
| `GET sys/key-status` | Keyring term and install time |
| `GET sys/rotate/config` | Automatic rotation on or off, interval, maximum operations |
| `GET sys/audit` | The number and types of audit devices. Never their options. |
| `GET sys/mounts` | KV and transit mounts by type and version |
| `LIST` and `GET <kv>/metadata/...` | Path, created time, updated time, current version, `max_versions`, `delete_version_after`. `custom_metadata` is dropped. |
| `LIST <transit>/keys`, `GET <transit>/keys/<name>` | Type, latest and minimum versions, version creation times, `auto_rotate_period`, `exportable`, `allow_plaintext_backup`, `deletion_allowed`. Public keys are dropped. |

Error values carry the status and path, never a response body. A sealed or uninitialized server answers nothing else:
the run is partial and retires nothing. An auto-unseal server also gets a placeholder `seal key` asset (not visible
unless the same KMS key is in a cloud source), which links the server to the cloud inventory.

## Assets and findings

| Asset | Subtype | Facts |
|---|---|---|
| Server | `vault-server` | Seal type, threshold and shares, storage type, version, keyring age and rotation, audit device count, which optional reads were refused |
| KV v2 secret | `vault-kv2-secret` | Path, created, last changed, versions |
| Transit key | `vault-transit-key` | Algorithm, strength, rotation period, last rotated, exportable |

The server `protects` its secrets, and a transit key is `stored_in` its server. Findings are on `crypto_asset`, so the
1.3 exception flow applies. Only critical and high reach Today. An unknown fact never raises a finding.

| Code | Severity | Raised when | What to do |
|---|---|---|---|
| `vault.single_unseal_share` | high | A Shamir seal with threshold 1. One holder can open the vault alone. | Re-key with a threshold of at least 2, or use auto-unseal. |
| `vault.memory_storage` | high | Storage type `inmem` (dev mode). | Do not use dev mode for anything that matters. |
| `vault.audit_disabled` | high | No audit device. Raised only if the source could read `sys/audit`. | Enable an audit device. |
| `vault.keyring_not_rotated` | medium | The keyring term is older than `vault_keyring_max_age_days` and automatic rotation is off. | Rotate it, and set `sys/rotate/config`. |
| `vault.sealed` | info | The server is sealed. | Unseal it. |
| `key.exportable` | medium | A transit key with `exportable` or `allow_plaintext_backup`. Its material can leave the server. | Create a key without these, and move the data. The setting cannot be turned off on an existing key. |
| `secret.stale` | by policy | A KV secret not changed for longer than `secret_max_age_days`. Existing 1.3 rule. | Rotate it. |
| `key.rotation_disabled`, `key.rotation_overdue` | by policy | A transit key with no automatic rotation, or past `max_rotation_days`. Existing 1.3 rules. | Set `auto_rotate_period`, or rotate. |
| `key.strength_below_policy`, `key.quantum_vulnerable` | by policy | The key's algorithm against the tenant's profile. Existing 1.3 rules. | Per the profile. |

`secret.no_expiry` (low) applies to Azure Key Vault secrets, not to KV v2. It is off until a tenant turns on
`secret_require_expiry`.

### The policy fields

| Field | Default | Range | Effect |
|---|---|---|---|
| `vault_keyring_max_age_days` | 365 | 30 to 3650 | Age after which an unrotated keyring raises `vault.keyring_not_rotated`. A missing or zero value takes the default. |
| `secret_require_expiry` | false | true or false | Raise `secret.no_expiry` for Azure Key Vault secrets with no expiry. Disabled secrets and certificate-managed secrets are left alone. |

Set them with the policy API shown in [HOST_ENCRYPTION.md](HOST_ENCRYPTION.md).

## Limits

- Preview. One live read so far: OpenBao 2.4.4 in dev mode, in the try-it stack (`deploy/try`), 2026-12-28. A
  token holding only the published policy read the seal status, keyring, audit devices (the `sudo` grant works),
  mounts, three transit keys and three KV v2 secrets; the run finished `ok` and raised `vault.memory_storage`,
  `vault.single_unseal_share`, `vault.audit_disabled`, `key.exportable`, `key.rotation_disabled` and
  `key.quantum_vulnerable`. Not run: HashiCorp Vault, AppRole login, a sealed or production server.
- The API shapes follow the Vault API reference and the OpenBao policy documents. The OpenBao API pages for the same
  endpoints could not be fetched when the policy was written; the two share an API at the fork.
- Vault Enterprise namespaces are not supported.
- Only KV v2 and transit are read. PKI, database secrets engines and other engines are not.
- A source cannot name its own CA bundle yet. A server behind a private CA needs that CA in the hub's system trust store.
- Without `sudo` on `sys/audit` the audit count is Unknown.

## Related

- [HOST_ENCRYPTION.md](HOST_ENCRYPTION.md): the Host encryption page and the host-side checks.
- [CRYPTO_POSTURE.md](CRYPTO_POSTURE.md): the cloud sources, the strength policy and source error classes.
- [CREDENTIAL_SOURCES.md](CREDENTIAL_SOURCES.md): keeping the credential in an external secret manager.
- `docs/ops/policies/vault-posture.hcl`: the policy file.
