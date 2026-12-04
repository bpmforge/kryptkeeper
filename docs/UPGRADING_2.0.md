# Upgrading to Kryptkeeper 2.0

Kryptkeeper 1.7 is the last release that only adds things. 2.0 is the release that removes two things you may rely on
today, and later adds the acting half of the crypto posture plan. This page tells you what to change **before** 2.0, using
1.7 as the release of notice. Nothing is removed, renamed or changed in behaviour in 1.7.

2.0 has no release date yet. The one date fixed so far is the sunset of the old key inventory response, below (1.7.1 moved it from 2027-06-30 to 2027-03-05).

## Ask your install what 2.0 changes for it

From 1.7 on, every install can list what 2.0 will change for it, drawn from its own data:

```bash
kryptkeeper doctor upgrade          # add --json for a script
```

or, with a `pki-admin` role, `GET /api/v1/system/upgrade-readiness`. Admins also see a dismissible banner in the console
while the list is not empty.

The command is local: it reads the same database the hub does, through the same environment, and shows every tenant. The
API shows the caller's tenant scope; agents and plugins are instance-wide, so only a platform super-admin (or a
single-tenant hub) sees those lines. Each line says what to do. Exit status of the command is 0 for nothing to do, 1 for
findings or a check that could not run, 2 for a usage error. A check that could not run is named, so an empty list never
hides a broken check.

| Check id | What it lists | What to do |
|---|---|---|
| `opsgenie_channels` | Notification rules that deliver through the Opsgenie plugin | Move each rule to Jira Service Management, PagerDuty or a webhook |
| `key_inventory_callers` | API keys that called `GET /api/v1/inventory/keys` in the last 30 days | Switch each integration to `GET /api/v1/crypto/assets?kind=key` |
| `agents_plain_http` | Agents old enough to be on a plain `http` hub URL (before 1.1.1) | Upgrade the agent and set `KRYPTKEEPER_HUB_URL` to the hub's https address |
| `plugins_retired_signer` | Plugin versions signed by a key the hub no longer trusts | Install the publisher's current signed release |
| `connectors_foreign_credentials` | Connectors bound to another tenant's credential or one of the wrong type (the 1.1.1 upgrade notes) | Re-bind the connector to a credential of its own tenant and type |

The list is code, and 2.0's design may add to it.

## Removal 1: the Opsgenie notification plugin (D-329)

Atlassian stopped selling Opsgenie on 2025-06-04 and ends support on 2027-04-05, so Kryptkeeper deprecated the plugin in
1.1 and removes it in 2.0. Until then it stays in the catalogue, and the hub logs a warning when it is installed and each
time it loads.

**What to do:** for each notification rule that uses it (`opsgenie_channels` lists them), choose another channel: Jira
Service Management, PagerDuty or a generic webhook ([NOTIFICATION_PLUGINS.md](ops/NOTIFICATION_PLUGINS.md),
[NOTIFICATIONS.md](ops/NOTIFICATIONS.md)). Then uninstall the Opsgenie plugin. After 2.0 a rule that still names it has
no channel to deliver through.

## Removal 2: the 1.2 shape of `GET /api/v1/inventory/keys` (D-340, D-377)

The old key inventory route answers with its 1.2 response shape. 2.0 removes that shape. The replacement is
`GET /api/v1/crypto/assets?kind=key`, which returns the stored inventory with the same keys plus their relations,
history and findings.

From 1.7 the old route marks itself deprecated on every response:

```
Deprecation: @1796256000
Sunset: Fri, 05 Mar 2027 23:59:59 GMT
Link: </api/v1/crypto/assets?kind=key>; rel="successor-version"
```

`Deprecation` is 2026-12-03, the 1.7 release; `Sunset` is the planned removal, 2027-03-05, at least 90 days after the
notice. The body is unchanged, and the route is marked `deprecated` in `docs/openapi.yaml`, so generated clients warn.
The hub counts calls per API key and day (a counter, not a log of requests) so the readiness report can name the callers.

**What to do:** find the callers with `kryptkeeper doctor upgrade` (`key_inventory_callers`), read the new route's schema
in `docs/openapi.yaml`, change each integration, and watch the list empty over 30 days. Two things to know:

- **The console's own Cloud keys page still reads the old route in 1.7.** It will be converted to the new route before
  2.0; this is a release blocker on our side, listed in [ROADMAP.md](ROADMAP.md), not something for you to do.
- **The SDKs in `sdk/` do not cover the crypto or code routes yet** (also on the roadmap). Until they do, call
  `GET /api/v1/crypto/assets` directly.

## What 2.0 is planned to add (planned, not promised)

These are the rest of the plan of 2026-12-01. They are intentions, they have no dates, and they may change or move; none
of them is in 1.7 and none of them is a reason to change anything now.

- Acting on a finding through the approval queue: a key rotation or re-encryption proposed by Kryptkeeper and approved by
  a second person (D-334). Planned, not promised.
- Stepping down to least-privilege accounts and rotating stored passwords and SSH keys (D-341). Planned, not promised.
  The privilege reduction plans you can generate today are read-only and stay that way until this lands.
- A relaunch of the product's description from "certificate lifecycle" to "crypto posture". Planned, not promised.
- A Preview label stays on an area until a recorded run on a real system removes it, and 2.0 does not wait for the ones
  that need a cloud account or paired hardware ([PREVIEW_REGISTER](release/PREVIEW_REGISTER.md)).

## Before you upgrade, in order

1. Run `kryptkeeper doctor upgrade` on the 1.7 hub and clear every line.
2. Upgrade agents, so none is on a plain `http` hub URL.
3. Read the 2.0 release notes when they exist; this page will be updated with anything else that changes.
