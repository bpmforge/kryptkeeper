# Upgrading to Kryptkeeper 2.0

Kryptkeeper 1.7 was the last release that only added things. 2.0 is the release that removes two things you may rely on.
This page tells you what to change, using 1.7 as the release of notice.

The old key inventory route is removed in 2.0 (it answers 410 Gone) and is a 404 in 2.1.

## Ask your install what 2.0 changes for it

Every install can list what 2.0 changes for it, drawn from its own data. Run it on the 1.7 hub before you upgrade, and
again on 2.0 after:

```bash
kryptkeeper doctor upgrade          # add --json for a script
```

or, with a `pki-admin` role, `GET /api/v1/system/upgrade-readiness`. Admins also see a dismissible banner in the console
while the list is not empty.

The command is local: it reads the same database the hub does, through the same environment, and shows every tenant. The
API shows the caller's tenant scope; agents and plugins are instance-wide, so only a platform super-admin (or a
single-tenant hub) sees those lines. Each line says what to do.

Exit status of the command: **0** nothing to do, **1** there are findings or a check could not run, **2** a usage error.
A check that could not run (its store is not configured or cannot be read) is named in the output and in the report's
`unchecked` list, and it makes the exit status 1, so an empty list never hides a broken check. Checks read tables a
database may not have yet (the acting tables arrive in 1.8, the rule marker in 2.0); a missing table means nothing is
there, and a table that exists but cannot be read means the check could not run.

| Check id | What it lists | What to do |
|---|---|---|
| `opsgenie_channels` | Notification rules that deliver through the Opsgenie plugin, which 2.0 removes, including the ones migration 000410 marked `channel_removed` | Create a replacement rule on Jira Service Management, PagerDuty or a webhook and delete the old one; the rule is kept, but cannot deliver until you do |
| `key_inventory_callers` | API keys that called the removed route `GET /api/v1/inventory/keys` in the last 30 days | Switch each integration to `GET /api/v1/crypto/assets?kind=key` |
| `actions_no_second_approver` | Tenants with actions enabled and fewer than two active users who can approve actions | Add a second approver (`pki-admin`, `pki-operator`, or a role with `action.approve`) in that tenant, or turn actions off for it |
| `sources_act_without_write_credential` | Sources with acting on and no write credential | Attach a write credential (not the read credential) to the source, or turn acting off for it |
| `agents_plain_http` | Agents old enough to be on a plain `http` hub URL (before 1.1.1) | Upgrade the agent and set `KRYPTKEEPER_HUB_URL` to the hub's https address |
| `plugins_retired_signer` | Plugin versions signed by a key the hub no longer trusts | Install the publisher's current signed release |
| `connectors_foreign_credentials` | Connectors bound to another tenant's credential or one of the wrong type (the 1.1.1 upgrade notes) | Re-bind the connector to a credential of its own tenant and type |

`opsgenie_channels` and `key_inventory_callers` are the two removals below. The approver and write credential checks
are about acting (1.8 and later): a tenant with acting on needs a second person, because the person who proposes an action
cannot approve it, and a source with its switch on but no write credential is refused when it tries to act. Both can be
fixed before or after the upgrade; they do not block it.

## Removal 1: the Opsgenie notification plugin (D-329)

Atlassian stopped selling Opsgenie on 2025-06-04 and ends support on 2027-04-05, so Kryptkeeper deprecated the plugin in
1.1 and **2.0 removes it**: the plugin, its manifest and its catalogue entry are gone, and a plugin that is installed no
longer runs. An install request for `kryptkeeper.opsgenie` answers "removed in 2.0", not "unknown".

**Your rules are kept.** Migration 000410 marks every notification rule that delivers through the plugin
`channel_removed` and changes nothing else about it (name, target, threshold, enabled). The hub logs one warning when it
starts, naming how many rules are marked. The Alerts page shows each with a "channel removed in 2.0" badge, and
`opsgenie_channels` lists them. Nothing is dropped silently, and nothing delivers through a marked rule: it fails like
any rule whose channel is unavailable until you move it. Pointing a marked rule at another plugin's target clears the mark.

**What to do:** for each rule `opsgenie_channels` lists, create a replacement rule on another channel and delete the old one
(a rule's channel cannot be edited, only its target and whether it is enabled): Jira Service Management through the ITSM
channel ([ITSM.md](ops/ITSM.md)), PagerDuty (built in, or the plugin) or a signed generic webhook
([NOTIFICATION_PLUGINS.md](ops/NOTIFICATION_PLUGINS.md), [NOTIFICATIONS.md](ops/NOTIFICATIONS.md)). Then uninstall the
Opsgenie plugin if it is still installed. You can do all of this before upgrading, and the 1.7 report lists the same rules
under the same id.

## Removal 2: the 1.2 shape of `GET /api/v1/inventory/keys` (D-340, D-377) - changed in 2.0

2.0 removed the 1.2 response shape. The route now answers `410 Gone` for the whole 2.0.x series, with a pointer to its
replacement, and **2.1 removes it, so the route answers 404**:

```
HTTP/1.1 410 Gone
Deprecation: @1796256000
Link: </api/v1/crypto/assets?kind=key>; rel="successor-version"
```

`Deprecation` stays the 1.7 release date, 2026-12-03, so a client that watches the header sees the same value it saw
before. There is no `Sunset` header and no removal date for 2.1. The route answers every method without credentials and
returns no inventory data, and it is no longer in `docs/openapi.yaml`. The hub no longer counts calls to it; the counter
table is kept, read-only, so `kryptkeeper doctor upgrade` can still name callers seen in the last 30 days, and 2.1 drops
the table.

The replacement is `GET /api/v1/crypto/assets?kind=key`, which returns the stored inventory with the same keys plus
their relations, history and findings (`GET /api/v1/crypto/assets/{id}` has the relations and the findings of one key).

**What to do:** find the callers with `kryptkeeper doctor upgrade` (`key_inventory_callers`), read the new route's schema
in `docs/openapi.yaml`, and change each integration. Things to know:

- **The console's Cloud keys page reads the new route.** Its table kept every column and filter, and each row can show the
  key's relations and findings.
- **SSH keys moved.** The SSH host and user keys the old route also listed are now at `GET /api/v1/inventory/ssh-keys`.
- **The old summary fields are not repeated.** `pqc_summary` and `providers` were rollups; read `GET /api/v1/crypto/summary`
  for the counts.
- **The SDKs in `sdk/` do not cover the crypto or code routes yet** (also on the roadmap). Until they do, call
  `GET /api/v1/crypto/assets` directly.

## What else changed since 1.7

2.0 itself carries only the two removals above and the relaunch of the product's description from "certificate
lifecycle" to "crypto posture". Two things you may have read about as planned shipped earlier, without breaking anything:

- **1.8:** acting on a finding through the approval queue (a key rotation or a default-encryption change proposed by
  Kryptkeeper and approved by a second person, D-334). Off by default.
- **1.9:** stepping a Linux host down to a least-privilege account and rotating stored SSH keys, Linux passwords and
  AppRole secret ids (D-341). Off by default. See [ACTIONS.md](ops/ACTIONS.md).

A Preview label stays on an area until a recorded run on a real system removes it, and 2.0 does not wait for the ones
that need a cloud account or paired hardware ([PREVIEW_REGISTER](release/PREVIEW_REGISTER.md)).

## Before you upgrade, in order

1. Run `kryptkeeper doctor upgrade` on the 1.7 hub and clear every line.
2. Upgrade agents, so none is on a plain `http` hub URL.
3. Read the 2.0 release notes when they exist; this page will be updated with anything else that changes.
