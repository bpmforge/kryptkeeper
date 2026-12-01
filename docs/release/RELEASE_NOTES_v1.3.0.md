# Kryptkeeper 1.3.0

Kryptkeeper now shows the keys, secrets and encryption settings in your cloud accounts, and which key
protects what. It is read-only and marked **preview**: the AWS collector is proven against an emulator
(7 of 7 checks, see [LIVE_RESULTS_CRYPTO_POSTURE_AWS_v1.3.md](LIVE_RESULTS_CRYPTO_POSTURE_AWS_v1.3.md)),
and the Azure and Google Cloud collectors are built against recorded-style fixtures and have not yet run on a
live tenant or project.

Operator guide: [docs/ops/CRYPTO_POSTURE.md](../ops/CRYPTO_POSTURE.md).

## Added

- **Cloud sources.** Connect an AWS account, an Azure subscription or a Google Cloud project (Sources page or
  `/api/v1/crypto/sources`). The hub refreshes each on a schedule (default 6 hours) and on demand. Each source is
  pinned to the account it first read, belongs to one tenant, and a partial refresh retires nothing.
- **A stored crypto inventory.** KMS keys, secrets, and the buckets, volumes, databases, tables, queues, topics and
  file systems they protect, with the relation between them. New pages: Cloud Keys, Data Encryption, Sources.
- **13 findings** (rotation, strength, key policy, pending deletion in use, imported material expiry, unencrypted
  resources, secret rotation and age) with an accepted-risk flow that uses the same two-person approval as a
  certificate exception. Only critical and high findings reach Today.
- **One strength policy** (SP 800-57, SP 800-131A, NIST IR 8547 final, optional CNSA 2.0), set per tenant at
  `PUT /api/v1/crypto/policy`.
- **Blast radius** for `disable_key`: what would stop working if a key were disabled.
- **CBOM** CycloneDX 1.6 export includes keys, data and the relations between them; the executive summary and
  evidence pack gain a crypto section; the MCP server gains `list_crypto_assets` and `get_crypto_asset`.

## Changed

- `GET /api/v1/inventory/keys` is now served from the stored inventory. The response shape is unchanged. The 1.2
  environment-variable sources still work and become read-only sources at start-up.
- Symmetric AES-256 keys, Google's symmetric algorithm and HMAC keys read `quantum_safe` in the PQC key counts.
  They used to read `vulnerable`, which was wrong.
- The roadmap rows that were targeted at "1.3" are re-labelled to the release that now carries them.

## Not in this release

Reading a key or secret value, rotating a key, re-encrypting data (2.0, through the approval queue), source-code
scanning (1.4) and Bluetooth (1.5). Azure and Google Cloud access findings, a console policy editor and multi-account
AWS organisations are on the [roadmap](../ROADMAP.md).

## Upgrade notes

- Four migrations (000389 to 000392), on SQLite and Postgres, with rollbacks. No new required settings.
- New optional setting `KRYPTKEEPER_CRYPTO_SOURCE_ENDPOINT_ALLOW` lists the emulator hosts a source may use.
- New permission use: the crypto routes need `discovery.manage` to write and `key.manage` or `report.read` to read.
