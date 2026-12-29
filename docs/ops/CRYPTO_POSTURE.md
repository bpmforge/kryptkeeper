# Keys and data encryption in your cloud accounts (preview)

Kryptkeeper 1.3 adds a stored inventory of the keys, secrets and storage resources in the cloud accounts you
connect, and shows which key protects what. It is read-only and marked **preview** in the console and the API
until each cloud has been proven on a real account (see [ROADMAP.md](../ROADMAP.md)).

**What it does not do:** read a key, a secret value or an object; change anything in your account while it only inventories; scan hosts,
disks, databases or Kubernetes; scan source code (1.4); audit Bluetooth (1.5). Kryptkeeper reports. Since 1.8 it can also, once an admin turns it on, turn on key rotation or set a bucket's default
key after a second person approves the plan (see [ACTIONS.md](ACTIONS.md)). Rotating a key now and re-encrypting stored data stay in your
cloud console.

## What you get

- **Keys** (Crypto estate in the sidebar; called Cloud Keys in 2.1 and earlier): every KMS, Vault and OpenBao key with custody, algorithm and strength, rotation,
  state, quantum label and findings. A key's page shows **what this key protects** and what would stop working if it
  were disabled (`GET /api/v1/blast-radius?action=disable_key&target=<id>`).
- **Data Encryption**: every bucket, volume, database, table, queue, topic, file system and secret with its
  encryption state and the key behind it.
- **Sources**: the accounts you connected, with status, last and next refresh and a plain error class.
- Findings, the strength policy, an accepted-risk flow, the CBOM, the executive summary and the evidence pack.
- An agent can read the same data through the MCP tools `list_crypto_assets` and `get_crypto_asset`.

## How it works

A **source** is one AWS account (with its regions), one Azure subscription or one Google Cloud project. The hub
refreshes each source on its schedule (default every 6 hours, 15 minutes to 7 days) and on **Refresh now**.
A refresh calls list, describe and get-configuration operations only, stores metadata, and records the result.

- A refresh that read every service **retires** what is no longer there (the row stays, marked retired).
- A refresh where any service failed is **partial**: it updates what it saw and retires nothing, so a missing
  permission can never make a resource look deleted. Narrow the source's services to stop a service you do not
  want, or grant the permission.
- Each source is **pinned** to the account it first read (the AWS account id, the Azure subscription, the Google
  project). If the credentials later act in a different account the refresh fails with `identity_mismatch` and
  stores nothing.
- A source and its credential belong to one tenant; another tenant never sees them, their assets or their findings.
- The hub keeps **no** key bytes, secret values or policy documents. From a key policy it keeps only whether any
  principal can use the key and whether another account can; from grants, a count.

Sources made from the 1.2 environment variables (`AWS_REGION`, `AZURE_KEYVAULT_URL` with `AZURE_ACCESS_TOKEN`,
`GCP_KMS_KEYRING` with `GOOGLE_ACCESS_TOKEN`) still work: the hub creates a read-only source for each at start-up,
reading only the key service, so `GET /api/v1/crypto/assets?kind=key` lists the same keys, from the store.

## Connect an AWS account

1. Create an IAM user or role for Kryptkeeper with the policy below, and store its access key in the credential
   store (Credentials, type `cloud_iam`, payload `{"access_key_id": "...", "secret_access_key": "..."}`).
2. Sources, **Add source**: provider AWS, the regions, optionally the services, the credential. Or leave the
   credential blank to use the hub's own AWS identity (an instance or task role): then you must enter the
   12-digit account id, which pins the source.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "KryptkeeperCryptoInventoryRead",
      "Effect": "Allow",
      "Action": [
        "sts:GetCallerIdentity",
        "kms:ListKeys", "kms:ListAliases", "kms:DescribeKey",
        "kms:GetKeyRotationStatus", "kms:GetKeyPolicy", "kms:ListGrants",
        "s3:ListAllMyBuckets", "s3:GetEncryptionConfiguration",
        "ec2:DescribeVolumes", "ec2:GetEbsEncryptionByDefault", "ec2:GetEbsDefaultKmsKeyId",
        "rds:DescribeDBInstances", "rds:DescribeDBClusters",
        "dynamodb:ListTables", "dynamodb:DescribeTable",
        "secretsmanager:ListSecrets", "secretsmanager:ListSecretVersionIds",
        "sqs:ListQueues", "sqs:GetQueueAttributes",
        "sns:ListTopics", "sns:GetTopicAttributes",
        "elasticfilesystem:DescribeFileSystems"
      ],
      "Resource": "*"
    }
  ]
}
```

There is no `kms:Decrypt`, no `secretsmanager:GetSecretValue` and no `s3:GetObject` in it, and Kryptkeeper never
calls them. Add an explicit `Deny` for those three if you want the account to enforce it. A customer key whose key
policy does not let the role call `kms:DescribeKey` appears as **not visible**; that is a fact, not an error.
A Secrets Manager secret shows its rotation state; a rotation that never finished is read from its version stages.

## Connect an Azure subscription

Provide a service principal's client secret (credential type `cloud_iam`, payload
`{"tenant_id": "...", "client_id": "...", "client_secret": "..."}`) or ready-made tokens
(`{"token": "<vault token>", "management_token": "<Resource Manager token>"}`), the subscription id, and optionally
the vault URLs (otherwise every vault in the subscription is read). Grant the principal read access only:
at the subscription, the `/read` actions for `Microsoft.KeyVault/vaults`, `Microsoft.Storage/storageAccounts`,
`Microsoft.Compute/disks`, `Microsoft.Compute/diskEncryptionSets` and `Microsoft.Sql/servers`
(including `encryptionProtector`); and in each vault, key `list`, `get` and `getrotationpolicy` (access policy) or
the data action `Microsoft.KeyVault/vaults/keys/read` (RBAC). Not the key operations (sign, decrypt, wrap, unwrap).
*Built against the Azure REST reference and recorded-style fixtures; not yet run against a live tenant.*

## Connect a Google Cloud project

Provide a service account key (credential type `cloud_iam`, payload `{"service_account_json": "..."}`) and the
project id (key rings optional: otherwise every location is read). A custom role with these permissions is enough:
`resourcemanager.projects.get`, `cloudkms.locations.list`, `cloudkms.keyRings.list`, `cloudkms.cryptoKeys.list`,
`cloudkms.cryptoKeys.get`, `storage.buckets.list`, `storage.buckets.get`, `compute.disks.list`,
`bigquery.datasets.get`, `bigquery.datasets.list`, `cloudsql.instances.list`.
*Built against the Google REST reference and fixtures; not yet run against a live project.*

## Secrets and managed clusters (1.6, preview)

Five more services read metadata only (D-368, D-367). They are **opt-in**: a source reads one only when its
`scope.services` names it, because the permission is new and a refused call would make every run of an existing
source partial. None returns a secret value; the collectors have no code path to fetch or access one.

| Service | Provider | Reads | Extra permission |
|---|---|---|---|
| `eks` | AWS | `ListClusters`, `DescribeCluster`: `encryptionConfig` key and resources, version | add `"eks:ListClusters", "eks:DescribeCluster"` to the statement above |
| `keyvault_secrets` | Azure | `GET {vault}/secrets` (id, enabled, created, updated, expiry, not-before, recovery level, content type present, managed) | vault access policy secret `list`, or RBAC data action `Microsoft.KeyVault/vaults/secrets/readMetadata/action` (the Key Vault Reader role has it; never `getSecret`) |
| `aks` | Azure | managed clusters list: `securityProfile.azureKeyVaultKms` | `Microsoft.ContainerService/managedClusters/read` at the subscription |
| `secretmanager` | GCP | `projects.secrets.list`, `projects.secrets.versions.list` (replication, CMEK key names, rotation, topics count, version times and states) | `secretmanager.secrets.list`, `secretmanager.versions.list` (never `secretmanager.versions.access`) |
| `gke` | GCP | `projects.locations.clusters.list`: `databaseEncryption` | `container.clusters.list` |

Each cluster is a `protected_resource` of subtype `k8s-cluster` with `managed=true`, `provider` and
`secrets_encryption`: `kms` (a customer key is named; the key is linked `protects` the cluster), `provider_default`
(EKS on Kubernetes 1.28 or later with no customer key: AWS envelope-encrypts all API data with an AWS-owned key,
see the EKS user guide "Default envelope encryption"), `off` (EKS before 1.28 with no config, AKS without Azure Key
Vault KMS, GKE with `databaseEncryption` not `ENCRYPTED`) or `unknown` (the cluster could not be described). Secrets
carry `created_at` and `last_changed_at` (so `secret.stale` applies), `expires_at` (for `secret.no_expiry`) and, for
Secret Manager, version counts by state, `latest_enabled_version_at`, `next_rotation_at` and `kms_keys`.

## Findings

| Code | Severity | Raised when |
|---|---|---|
| `key.rotation_disabled` | medium | a customer-managed symmetric key has rotation off |
| `key.rotation_overdue` | medium | its rotation period is longer than the policy allows (default 365 days) |
| `key.strength_below_policy` | high | an asymmetric key is below the profile's floor on today's date |
| `key.quantum_vulnerable` | info | an asymmetric key that wraps or agrees keys; the migration list. Never on Today |
| `key.policy_any_principal` | high | the key policy lets any principal use the key (a wildcard with no narrowing condition) |
| `key.pending_deletion_in_use` | critical | a key that is disabled or scheduled for deletion still protects live resources |
| `key.imported_material_expiring` | high | imported key material expires within the window (default 30 days) |
| `key.not_visible` | low | a resource is protected by a key the source cannot describe |
| `resource.unencrypted` | high | encryption at rest is off |
| `resource.provider_managed_key` | low | **off by default**; with the tenant policy `require_customer_managed_keys` it flags provider-owned or managed keys |
| `secret.rotation_disabled` | medium | a secret has no rotation configured |
| `secret.rotation_stuck` | high | a rotation started more than a day ago and never finished |
| `secret.stale` | low | not rotated within the policy age (default 365 days) |

"No encryption metadata" does not mean unencrypted: a DynamoDB table with no SSE description, a secret with no key id
and a queue with SQS-managed encryption are encrypted with an AWS-owned key and read `provider_default`. Only
critical and high findings reach **Today**. An accepted-risk exception (`target_type: crypto_asset`) uses the same
two-person approval and expiry as a certificate exception.

## The strength policy

One versioned policy (`internal/cryptopolicy`) scores every algorithm: classical strength from NIST SP 800-57, floors
from SP 800-131A, and the transition dates from NIST IR 8547 (October 2026): quantum-vulnerable public-key algorithms
(RSA, ECDSA, EdDSA, ECDH, DH) are deprecated after 2030 and disallowed after 2035, whatever their size; 112-bit
symmetric and hash use is disallowed after 2030. Until those dates such a key reads **warn**, not fail. AES-256 is
quantum safe, AES-128 weakened (category 1), RSA and elliptic-curve keys vulnerable. The optional `cnsa-2.0` profile
is the NSA suite (AES-256, SHA-384 or 512, ML-KEM-1024, ML-DSA-87). Set the profile and thresholds per tenant:

```bash
curl -sS -X PUT "$HUB/api/v1/crypto/policy" -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"profile":"nist-2030","require_customer_managed_keys":false,"max_rotation_days":365,
       "secret_max_age_days":365,"import_expiry_window_days":30}'
```

The 1.3 release changes one existing label: a symmetric AES-256 key (`SYMMETRIC_DEFAULT`, Google's symmetric
algorithm, an HMAC key) used to read `vulnerable` in the PQC key counts and now reads `quantum_safe`, because Shor's
algorithm does not break it. (The 1.2 key inventory route that carried this count was removed in 2.0.)

## Errors you may see on a source

| Class | Meaning |
|---|---|
| `access_denied` | the credentials were refused for part of the account; the refresh is partial |
| `identity_mismatch` | the credentials belong to a different account than the source is pinned to |
| `identity_unavailable`, `credential_unavailable` | the account could not be identified, or the credential could not be read or belongs to another tenant |
| `unreachable`, `timeout` | the endpoint could not be reached (the egress guard refuses loopback and link-local addresses) |
| `invalid_source` | the source was edited during the run, or its settings no longer pass validation |

Only the class is shown; the provider's own message stays in the hub log.

## See also (1.6)

The `eks`, `keyvault_secrets`, `aks`, `secretmanager` and `gke` services above feed the Host encryption page. Disks,
databases, key files and Kubernetes control planes on hosts are in [HOST_ENCRYPTION.md](HOST_ENCRYPTION.md). Vault and
OpenBao sources are in [VAULT_POSTURE.md](VAULT_POSTURE.md).

## Testing against an emulator

`endpoint_url` (AWS only) points a source at an emulator. It is accepted only for hosts listed in
`KRYPTKEEPER_CRYPTO_SOURCE_ENDPOINT_ALLOW` (comma separated, host or host:port), it needs a stored credential (the
hub's own identity is never sent to a custom endpoint), and loopback is dialled only for such a host. See
`tests/live/crypto-posture-aws` and [LIVE_RESULTS_CRYPTO_POSTURE_AWS_v1.3.md](../release/LIVE_RESULTS_CRYPTO_POSTURE_AWS_v1.3.md).
