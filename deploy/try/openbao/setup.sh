#!/bin/sh
# Fills the demo OpenBao server with transit keys and KV secrets, then makes the
# read-only token the Kryptkeeper source uses, holding only the published
# posture policy (docs/ops/policies/vault-posture.hcl). The secret values are
# placeholders; Kryptkeeper never reads them.
set -eu
i=0
until bao status >/dev/null 2>&1; do
  i=$((i+1)); [ "$i" -ge 60 ] && { echo "OpenBao did not start" >&2; exit 1; }
  sleep 1
done
bao secrets list | grep -q '^transit/' || bao secrets enable transit
# Exportable, so its key material can leave the server (key.exportable).
bao write -f transit/keys/payments-signing type=rsa-2048 exportable=true >/dev/null
# No automatic rotation (key.rotation_disabled).
bao write -f transit/keys/orders-encryption type=aes256-gcm96 >/dev/null
# Rotates every 30 days: the well-behaved one.
bao write -f transit/keys/session-tokens type=ecdsa-p256 auto_rotate_period=720h >/dev/null
bao kv put secret/payments/card-processor api_key=demo-placeholder >/dev/null
bao kv put secret/payments/database password=demo-placeholder >/dev/null
bao kv put secret/web/session-signing key=demo-placeholder >/dev/null
sed -e 's/KV_MOUNT/secret/g' -e 's/TRANSIT_MOUNT/transit/g' /policy/vault-posture.hcl > /tmp/posture.hcl
bao policy write kryptkeeper-posture /tmp/posture.hcl >/dev/null
# Dev mode keeps everything in memory, so a restarted server needs a new token.
# No default policy: the token holds the posture policy and nothing else.
if [ ! -s /openbao-token/token ] || ! bao token lookup "$(cat /openbao-token/token)" >/dev/null 2>&1; then
  bao token create -policy=kryptkeeper-posture -no-default-policy -orphan -period=768h -field=token > /openbao-token/token.new
  mv /openbao-token/token.new /openbao-token/token
fi
echo "demo OpenBao ready: 3 transit keys, 3 KV secrets, posture token created"
