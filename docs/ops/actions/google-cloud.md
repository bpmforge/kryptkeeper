# Acting on Google Cloud: the write roles (preview)

Part of the [operator guide](../ACTIONS.md). Google Cloud has been run against recorded responses that follow Google's
API reference as read on 2026-12-03. It has not run on a real project, so these types stay Preview.

## What 1.8 does on Google Cloud

| Action type | Call | Undo |
|---|---|---|
| `crypto.key.enable_rotation` (Cloud KMS) | Patch the crypto key's rotation period (90 days) and next rotation time (now plus the period) | Patch back the captured values; if there were none, clear both |
| `crypto.default_encryption.set` (Cloud Storage) | Patch the bucket's default key name to the key you chose, with a metageneration precondition so the write fails if the bucket changed since the plan | Patch back the captured key name, or remove it |

Making a new key version primary is **not** done in 1.8. The new version could not be removed afterwards.

## Rules that the plan follows

- Only symmetric encrypt/decrypt keys support automatic rotation. Others are refused.
- The period is at least 24 hours. Google moves the next rotation time forward by itself after each rotation, so the
  check after the change tests the period and "in the future", not an exact time.
- **Buckets:** the key must be in the bucket's location, the bucket must not be dual-region, and the Cloud Storage
  service agent of the bucket's project must already be allowed to use the key. Kryptkeeper never grants that role (it
  would need to edit the key's IAM policy). If any of those is missing the plan is refused with that reason.
- Existing objects are not changed.

## The write identity

A service account used only for acting, never the one the source reads with. Store its key as a `cloud_iam` credential
`{"service_account_json": "..."}` (a ready access token also works). The hub asks for the `cloud-platform` scope, which
covers Cloud KMS and Cloud Storage, so the limit is the roles below, not the scope.

Create two custom roles and bind each to the **named resource only**. Do not bind at the project, folder or
organization. The predefined KMS admin role also creates and destroys keys and edits IAM; do not use it.

| Custom role | Permissions | Bind on |
|---|---|---|
| Key rotation writer | `cloudkms.cryptoKeys.get`, `cloudkms.cryptoKeys.update` | each named crypto key |
| Bucket default key writer | `storage.buckets.get`, `storage.buckets.update` | each named bucket |

Example commands. They are not taken from Google's reference for this release; check them against the current `gcloud`
documentation before use.

```
gcloud iam roles create kryptkeeperKeyRotation --project=<project-id> \
  --title="Kryptkeeper key rotation writer" \
  --permissions=cloudkms.cryptoKeys.get,cloudkms.cryptoKeys.update

gcloud iam roles create kryptkeeperBucketDefaultKey --project=<project-id> \
  --title="Kryptkeeper bucket default key writer" \
  --permissions=storage.buckets.get,storage.buckets.update
```

Bind each role on the one key or bucket with the resource's own add-IAM-policy-binding command (for a key,
`gcloud kms keys add-iam-policy-binding`; for a bucket, `gcloud storage buckets add-iam-policy-binding`).

| Permission | Status |
|---|---|
| `cloudkms.cryptoKeys.get` | Used by the inventory policy in [CRYPTO_POSTURE.md](../CRYPTO_POSTURE.md) |
| `cloudkms.cryptoKeys.update` | **Unconfirmed** for patch: Google's patch page did not list it; its sibling pages do. Confirm in the first live run |
| `storage.buckets.update` | Named on Google's bucket patch page |
| `storage.buckets.get` | **Unconfirmed** for this call: the patch page named only the update permission. Needed for the read-back; confirm in the first live run |
| Whether the caller also needs a KMS permission to set a bucket's key | **Unconfirmed**; Google's page does not say |

### What this cannot narrow

`storage.buckets.update` cannot be limited to the encryption field. The same permission lets its holder change the
bucket's lifecycle rules, versioning and other settings. The only limits are binding the role to the named bucket and
the audit rows. Say so to whoever approves the role.

### Extra permissions on the read identity

Besides the inventory policy in [CRYPTO_POSTURE.md](../CRYPTO_POSTURE.md), the bucket dry run reads the key's IAM policy to
check that the service agent can use it: `cloudkms.cryptoKeys.getIamPolicy` on the named keys.

## Throttles

Cloud KMS management writes are metered at 100 tokens a minute per project and region (reads 600) since February 2026.
One resource per proposal stays far below that. A 429 is retried with backoff.

## Not confirmed

- Whether clearing a rotation by patching both masked fields with no value works as expected (tested on recorded
  responses only).
- Bucket metadata consistency after the patch and its rate limit.
