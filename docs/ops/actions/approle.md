# Acting on Vault and OpenBao: the AppRole policy

Part of the [operator guide](../ACTIONS.md). Rotation of an AppRole secret id ran on OpenBao and Vault with
exactly the policy below, in dev mode over plain HTTP
([the record](../../release/LIVE_RESULTS_ROTATION_STEPDOWN_v1.9.md)).

## What 1.9 does

`access.credential.rotate` on a stored AppRole credential: create a new secret id, store it sealed as the credential's
next version, log in with it, then (after the grace period) destroy the old secret id by its accessor. The old
accessor is destroyed only after the new secret id has logged in. Kryptkeeper rotates only the secret ids it created
itself and never touches the role's own settings, policies or the role id.

## The policy

The identity Kryptkeeper rotates with is the AppRole credential being rotated. Give its policy exactly these paths on
its own role, and nothing wider. Replace `<mount>` (often `approle`) and `<role>`.

```hcl
path "auth/<mount>/role/<role>/secret-id" {
  capabilities = ["create", "update", "list"]
}
path "auth/<mount>/role/<role>/secret-id/lookup" {
  capabilities = ["update"]
}
path "auth/<mount>/role/<role>/secret-id-accessor/lookup" {
  capabilities = ["update"]
}
path "auth/<mount>/role/<role>/secret-id-accessor/destroy" {
  capabilities = ["update"]
}
```

Notes:

- The first path lists accessors (`LIST`) and creates a secret id. Both are on one path in Vault and OpenBao.
- Do not grant `auth/<mount>/role/<role>` itself. A rotation never edits the role.
- Set `secret_id_ttl` on the role. If the hub stops between creating a secret id and storing it, that one id stays
  alive until its TTL (roadmap row "Remove a leftover AppRole secret id").
- The role must allow more than one valid secret id at a time (`secret_id_num_uses` and the role's bound CIDRs must let
  the new id log in before the old one is destroyed).
- This policy ran as written on OpenBao 2.7.3 and Vault 1.17.6 on 2026-12-08.
