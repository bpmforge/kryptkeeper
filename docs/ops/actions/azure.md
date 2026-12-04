# Acting on Azure Key Vault: the write role (preview)

Part of the [operator guide](../ACTIONS.md). Azure has been run against recorded responses that follow Microsoft's API
reference as read on 2026-12-03. It has not run on a real tenant, so this type stays Preview.

## What 1.8 does on Azure

| Action type | Call | Undo |
|---|---|---|
| `crypto.key.enable_rotation` | Update Key Rotation Policy: one Rotate action 90 days after the version's creation, keeping the policy's expiry time | Update Key Rotation Policy with the policy the key had before |

Applies to **vaults** (data-plane calls on the vault URL). Managed HSM is out of scope. Rotating a key now (Rotate Key)
is **not** called in 1.8: it creates a version that cannot be removed. Do not grant it.

## Rules from Azure that the plan follows

- A rotation policy holds at most two lifetime actions (one Rotate, one Notify). A key whose policy has anything else is
  refused, not rewritten.
- The rotate time must be at least 7 days. If the policy sets an expiry time, it must be at least 28 days and at least 7
  days after the rotate time.
- **A key whose current version is already older than 90 days is refused.** The vault might rotate it at once, and a
  rotation cannot be undone. In 1.8 the rotate time is fixed at 90 days (a per-source setting is on the roadmap).
- The plan always sends the whole desired policy and checks it by reading it back.

## The write identity

A service principal used only for acting, never the one the source reads with. Store it as a `cloud_iam` credential
`{"tenant_id": "...", "client_id": "...", "client_secret": "..."}` (a ready vault token also works).

The vault must use the **role-based access model**. With the older vault access policies, permissions apply to the
whole vault and cannot be limited to named keys; do not enable acting on such a vault.

### Custom role

The built-in Key Vault Crypto Officer role also allows deleting keys. Use a custom role instead, assigned at the scope of
each named key. **Unconfirmed:** Microsoft's RBAC guide lists the operations (get, rotate, get rotation policy, set
rotation policy) but not the exact data-action strings. The strings below follow the pattern of its custom-role
example. Before you create the role, copy the exact strings from the built-in role definition in your tenant, and
check which of the two permissions the Update call enforces (Microsoft's pages disagree: "update" on one, a dedicated
set-rotation-policy permission on the other). Keep whichever is enforced and nothing else.

```json
{
  "Name": "Kryptkeeper key rotation writer",
  "IsCustom": true,
  "Description": "Reads a key and its rotation policy and sets the rotation policy. Nothing else.",
  "Actions": [],
  "NotActions": [],
  "DataActions": [
    "Microsoft.KeyVault/vaults/keys/read",
    "Microsoft.KeyVault/vaults/keys/getrotationpolicy/action",
    "Microsoft.KeyVault/vaults/keys/setrotationpolicy/action"
  ],
  "NotDataActions": [],
  "AssignableScopes": [
    "/subscriptions/<subscription-id>/resourceGroups/<resource-group>"
  ]
}
```

The definition above is assignable in the vault's resource group. **Assign** it (a role assignment, not part of the
definition) at the scope of each named key,
`/subscriptions/<subscription-id>/resourceGroups/<resource-group>/providers/Microsoft.KeyVault/vaults/<vault-name>/keys/<key-name>`.
It is unconfirmed whether Azure accepts a key's resource id directly in `AssignableScopes`; if it does, use that
narrower entry.

| String | Status |
|---|---|
| `Microsoft.KeyVault/vaults/keys/read` | Named in [CRYPTO_POSTURE.md](../CRYPTO_POSTURE.md) as the RBAC data action for reading keys; **still check it in your tenant**, because the research for this release did not confirm any of the three strings against Microsoft |
| `Microsoft.KeyVault/vaults/keys/getrotationpolicy/action` | **Unconfirmed** string |
| `Microsoft.KeyVault/vaults/keys/setrotationpolicy/action` | **Unconfirmed** string; Microsoft's Update page names "update" as the permission, so this one may need to be the key update data action instead |

Assign the role once per named key, at that key's scope. Assigning at the vault, resource group or subscription widens it
to every key below.

### Extra permissions on the read identity

The dry run and the check read through the source's read credential: key read (`.../keys/read`) and the rotation
policy read (`.../keys/getrotationpolicy/action`, **unconfirmed** string; the inventory policy in
[CRYPTO_POSTURE.md](../CRYPTO_POSTURE.md) names the data-plane operation `getrotationpolicy`).

## Throttles and effects

A vault allows 4000 other transactions per 10 seconds per region for software keys; one resource per proposal keeps a
run far below it. Each scheduled rotation adds a charge on the Azure side.

## Not confirmed

- What Get Key Rotation Policy returns for a key that never had one, and whether the "no policy at all" state can be
  restored. The undo puts back the policy the plan captured; whether a key with no policy at all can be returned to exactly that state is not checked.
- Whether an omitted member in the update is kept or cleared (the plan avoids the question by sending the full policy).
