# Kryptkeeper 2.0.0

Kryptkeeper 2.0 is the release that removes two things and says plainly what the product is: crypto posture, with a
certificate authority and lifecycle manager at its core. Everything that ran on 1.9 keeps running; the list of what
breaks is short and the readiness command prints it for your install.

## What breaks

- **The Opsgenie notification plugin is removed.** A rule that names it is kept, marked `channel_removed`, shown in the
  console and in `kryptkeeper doctor upgrade`, and the hub logs one warning at start. It sends nothing. Create a rule
  for Jira Service Management (through the ITSM channel), PagerDuty or a webhook and delete the old one.
- **The 1.2 shape of `GET /api/v1/inventory/keys` is removed.** The route answers `410 Gone` with a `Link` to
  `GET /api/v1/crypto/assets?kind=key` for all of 2.0.x and `404` from 2.1. SSH host and user keys moved to
  `GET /api/v1/inventory/ssh-keys`. The console already uses the new routes.

Nothing else is removed or renamed.

## What is new

- **Positioning.** README, site, proof page, chart and image labels, the `--help` banner and the MCP description now
  describe Kryptkeeper as inventory, score and fix for certificates, keys and encryption, with the CA and lifecycle
  manager at its core. Every claim has a proof-page panel behind it.
- **Upgrade readiness** adds four checks (see the changelog). A check that could not run is named, and an empty list
  never hides one.
- **Console.** The Cloud keys page shows relations and findings per key on demand; the Alerts page marks rules whose
  channel was removed.

## What is proven, and what is not

Acting (1.8) and rotation and step-down (1.9) are Preview where the register says so. Acting on AWS ran on AWS's
emulator (25 of 25 checks), not on a real account. Azure and Google Cloud actions ran against recorded responses.
Rotation and Linux step-down ran on Debian 12 and Rocky 9 containers with OpenBao and Vault (94 of 94), not on virtual
machines. The records are in `docs/release/`.

## Before you upgrade

Run `kryptkeeper doctor upgrade` on 1.9 (or 1.7 and later). Back up as you do for any upgrade. Going back to 1.9 is a
restore from that backup, not a binary swap: 2.0 applies one migration (000410, which adds
`notification_rules.channel_removed`). See [UPGRADING_2.0.md](../UPGRADING_2.0.md).
