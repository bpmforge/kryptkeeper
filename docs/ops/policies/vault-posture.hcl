# Kryptkeeper posture policy for HashiCorp Vault and OpenBao (W44-11, D-366).
#
# Attach this policy to the token, or to the AppRole, that a Kryptkeeper "vault" crypto source uses.
# It grants read of metadata only. It has no data/ path, no transit export, backup, encrypt or
# decrypt, and no create, update, delete or patch on any path. A token holding only this policy
# cannot read a secret value, cannot take a key out of Vault and cannot change anything.
#
# Capabilities per path, checked against the Vault API reference and the Vault and OpenBao policy
# documents (the two share one API and the same root-protected path list). A GET maps to "read" and a
# LIST maps to "list" (https://developer.hashicorp.com/vault/docs/concepts/policies).
#
#   Path (under /v1/)             Method  Capability     Documentation
#   ---------------------------   ------  -------------  --------------------------------------------------------------
#   sys/seal-status               GET     none           api-docs/system/seal-status (unauthenticated; no policy line)
#   sys/key-status                GET     read           api-docs/system/key-status (no capability stated; not root-protected)
#   sys/rotate/config             GET     read           api-docs/system/rotate-config (no capability stated; only POST sys/rotate is root-protected)
#   sys/audit                     GET     read + sudo    api-docs/system/audit ("sudo required"); concepts/policies root-protected list
#   sys/mounts                    GET     read           api-docs/system/mounts (no capability stated; only sys/mounts/auth/:path/tune is root-protected)
#   <kv>/metadata/                LIST    list           api-docs/secret/kv/kv-v2 ("list capability on this /metadata/ path")
#   <kv>/metadata/<path>          GET     read           api-docs/secret/kv/kv-v2 (read secret metadata; no capability stated)
#   <transit>/keys                LIST    list           api-docs/secret/transit (list keys; no capability stated)
#   <transit>/keys/<name>         GET     read           api-docs/secret/transit (read key; no capability stated)
#   auth/approle/login            POST    none           api-docs/auth/approle (unauthenticated; used only with AppRole credentials)
#
# URLs: https://developer.hashicorp.com/vault/api-docs/... and https://developer.hashicorp.com/vault/docs/concepts/policies;
# OpenBao: https://openbao.org/docs/concepts/policies/ (root-protected list identical for the paths above).
# The OpenBao API pages for the same endpoints could not be fetched when this was written (the site
# renders client-side); the OpenBao API is the Vault API at the point of the fork, and its policy
# document lists the same root-protected paths. Where a page states no capability, the capability is
# the policy-document mapping of the HTTP verb, and the path is absent from the root-protected list.
#
# Why sudo on sys/audit: it is on the root-protected list, so "read" alone is refused. The grant is
# for that one path and does not widen anything else. If you would rather not give any sudo, delete
# the sys/audit block: the source then reports the audit device count as unknown and Kryptkeeper
# raises no "no audit device" finding for the server.
#
# Placeholders to replace before use:
#   KV_MOUNT       the path of each KV v2 secrets engine, for example "secret". Repeat the two kv blocks per mount.
#   KV_PREFIX      optional. To read only part of a mount, replace "metadata/*" with "metadata/KV_PREFIX/*" and keep
#                  a matching "kv_mounts" / "path_prefixes" scope on the Kryptkeeper source.
#   TRANSIT_MOUNT  the path of each transit engine, for example "transit". Repeat the transit blocks per mount.
#
# The source's scope must list the same mounts, or leave them empty to have Kryptkeeper find them
# through sys/mounts. Kryptkeeper reads no path that this file does not grant.

path "sys/key-status" {
  capabilities = ["read"]
}

path "sys/rotate/config" {
  capabilities = ["read"]
}

path "sys/audit" {
  capabilities = ["read", "sudo"]
}

path "sys/mounts" {
  capabilities = ["read"]
}

# KV v2: metadata only. Never "KV_MOUNT/data/*": that is where secret values are.
path "KV_MOUNT/metadata/*" {
  capabilities = ["read", "list"]
}

# Transit: key metadata only. Never export, backup, encrypt, decrypt, sign, hmac or rewrap.
path "TRANSIT_MOUNT/keys" {
  capabilities = ["list"]
}

# "+" matches exactly one path segment, so nothing under keys/<name>/ is granted.
path "TRANSIT_MOUNT/keys/+" {
  capabilities = ["read"]
}
