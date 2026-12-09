# Acting on AWS: the write policy (preview)

Part of the [operator guide](../ACTIONS.md). AWS has been run against AWS's own emulator only (25 of 25 live checks on 2026-12-05, recorded in `docs/release/LIVE_RESULTS_ACTIONS_AWS_v1.8.md`; the emulator does not enforce IAM or key policies). The calls follow the AWS
API reference as read on 2026-12-03 and have not run on a real account, so this type stays Preview.

## What 1.8 does on AWS

| Action type | Calls | Undo |
|---|---|---|
| `crypto.key.enable_rotation` (KMS) | `EnableKeyRotation` with the source's rotation period (90 to 2560 days, 365 if unset) | `DisableKeyRotation`, or `EnableKeyRotation` with the earlier period |
| `crypto.default_encryption.set` (S3) | `PutBucketEncryption` with algorithm `aws:kms`, the full key ARN, and the bucket's current bucket-key flag and blocked types | `PutBucketEncryption` with the captured earlier configuration |

`RotateKeyOnDemand` is **not** called in 1.8. A rotation on demand cannot be undone, so the policy below omits it.
Do not add `kms:RotateKeyOnDemand` to this role.

## The write identity

One IAM user or role per source, used only for acting. Store its access key in Kryptkeeper's credential store (type
`cloud_iam`, payload `{"access_key_id": "...", "secret_access_key": "...", "session_token": "..."}`; the token is
optional). The hub never uses an ambient identity (an instance or task role) for actions. It must not be the identity
that the source reads with.

Replace each placeholder with a **named** key or bucket. Add one entry per key and per bucket. No statement uses a
wildcard on the resource.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "KryptkeeperKeyRotation",
      "Effect": "Allow",
      "Action": [
        "kms:EnableKeyRotation",
        "kms:DisableKeyRotation",
        "kms:GetKeyRotationStatus"
      ],
      "Resource": [
        "arn:aws:kms:<region>:<account-id>:key/<key-id>"
      ]
    },
    {
      "Sid": "KryptkeeperBucketDefaultEncryption",
      "Effect": "Allow",
      "Action": [
        "s3:PutEncryptionConfiguration",
        "s3:GetEncryptionConfiguration"
      ],
      "Resource": [
        "arn:aws:s3:::<bucket-name>"
      ]
    }
  ]
}
```

Leave out the statement for the type you do not use. Use the partition that matches your account (`aws-cn` and
`aws-us-gov` are accepted in key ARNs).

### The key policy must also allow it

For KMS, the permission is checked against the key's own policy. The key policy has to allow the write identity,
directly or by enabling IAM policies for the account. Kryptkeeper never edits a key policy. If the key policy blocks the
identity, the step fails and the run rolls back. The provider's audit trail shows the denied call.

### What the policy cannot do

- It cannot change a key policy, schedule a key for deletion, disable a key, decrypt, or write an object.
- `s3:PutEncryptionConfiguration` is the permission for the whole encryption configuration of that bucket. The hub
  copies every field it does not mean to change, but the permission itself is not narrower.
- The bucket owner holds `s3:PutEncryptionConfiguration` and `s3:GetEncryptionConfiguration` by default. When the source records its 12-digit account id, the hub
  sends it as the expected bucket owner on every call, so a wrong account fails with 403.

## Extra permissions on the read identity

The dry run and the check after the change read through the source's **read** credential. Besides the inventory policy
in [CRYPTO_POSTURE.md](../CRYPTO_POSTURE.md), the actions use:

| Permission | Used for |
|---|---|
| `kms:DescribeKey` | Key is customer-managed, symmetric, enabled, in the bucket's Region |
| `kms:GetKeyRotationStatus` | Rotation setting before and after |
| `kms:GetKeyPolicy`, `kms:ListGrants` | Whether the writers can use the new bucket key. If these are denied the plan carries the warning `cannot_confirm_writers_can_use_key` and does not refuse |
| `s3:GetBucketLocation`, `s3:GetEncryptionConfiguration` | Bucket Region and current default |

## Which keys and buckets qualify

- **Rotation:** customer-managed, symmetric encryption keys that are enabled and not pending deletion. Not supported:
  asymmetric and HMAC keys, imported key material, keys in a custom key store, AWS managed keys (always yearly), and
  multi-Region replicas (act on the primary).
- **Default encryption:** the key must be named by its full ARN (`.../key/<id>`, no alias), in the same Region as the
  bucket, and the bucket's current default must be S3-managed or KMS. Dual-layer encryption and directory buckets are
  out of scope.

## Throttles and timing

Enable is limited to 15 requests per second per account and Region, disable to 5. One resource per proposal keeps a run
far below that. KMS reads are eventually consistent, so the check after the change retries for up to 30 seconds.

## Not confirmed

- Whether repeating `EnableKeyRotation` with the same period moves the next rotation date. The plan treats it as
  recalculated, so undo restores the setting and not the date.
- Consistency of the S3 encryption configuration right after a put; the check polls for up to 30 seconds.
- The AWS condition key that limits the rotation period a principal may set is not used in this policy.
