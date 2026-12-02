# Automation accounts and the privilege plan (preview)

Kryptkeeper 1.5 answers a question most certificate tools leave open: **which accounts does Kryptkeeper itself use to
reach your hosts and services, how much can each one do, and how little could it do and still renew your certificates?**

It is a report and a plan. It is read-only. Kryptkeeper never changes an account on a host, never rotates a secret and
never runs the plan it writes: that is a 2.0 item (D-334, D-341, see [ROADMAP.md](../ROADMAP.md)). The one thing 1.5
writes is to Kryptkeeper's own store: a **bootstrap credential** can expire, and the hub then destroys its copy of the
secret. Decisions: D-341 (observe in 1.x, act in 2.0), D-355 (the report and its findings), D-356 (the plan), D-357
(bootstrap credentials), D-358 (the facts).

Marked **Preview** in the console. A container-lab run of the whole flow is recorded in
[LIVE_RESULTS_ACCOUNT_ACCESS_v1.5.md](../release/LIVE_RESULTS_ACCOUNT_ACCESS_v1.5.md); it was not run on lab VMs.

## What an automation account is

A row in **Credentials** (`outbound_credentials`): a password, SSH key, cloud access key or token that Kryptkeeper uses
to log in to a managed target, an inventory source, an issuer connector, a ticketing system, a SCEP back end, a crypto
source, a Kubernetes cluster, or a credential source such as Vault. It may be stored in Kryptkeeper (local) or fetched
each time from Vault, OpenBao or a PAM plugin (external). Human users and their roles are not accounts here; the access
review report covers them.

Accounts stay in that table. The report is computed from what references them, so there is one source of truth.

## The facts shown for each account

| Fact | Where it comes from | Limit |
|---|---|---|
| Type, source (local or external), tenant, privileged flag and reason | the credential row | |
| **Secret age** | set when the credential is created and whenever its secret changes. A Vault or OpenBao KV v2 source reports the time of the referenced version from its metadata endpoint (the data endpoint is never called) | **Approximate** for credentials that existed before 1.5: they start from their last update time until the secret next changes. A PAM plugin does not report it yet, so it shows as unknown |
| **Last use** | set when the hub uses the secret successfully, **at most once an hour** per credential, so the hot path does not write on every call | Hourly resolution; a credential used only by something that never resolves it shows no use |
| **Where it is used** | every reference: managed targets, inventory sources, issuer, ITSM and SCEP connectors, crypto sources, Kubernetes clusters, credential-source logins | |
| **Privilege on each host** | recorded by **every scan** from the `sudo -l` classification the preflight already runs. Classes: `root` (uid 0), `sudo_all` (unrestricted sudo), `sudo_broad` (cat or install on wildcard paths), `helper` (only the pinned helper), `none` | The class is per scan, so it is as old as the last scan. **The WinRM (Windows) class is not recorded in 1.5**; those hosts show no class |
| **Items reached** | certificates, keys and keystores found on the host by the scan (the recorded files), Kubernetes Secrets, cloud keys | Only what scans found |
| **Bootstrap state** | see below | |

An account in another tenant is never listed, even when it reaches the same host.

## The console

- **Automation accounts** (Access group, Preview badge): one row per account with type, source, privilege, hosts, items,
  secret age, last use and findings. Filter by finding. Click a row for the account page: items and hosts, privilege per
  host, findings, and the Bootstrap panel.
- An **Access** section on a certificate or key page: the accounts that can reach it and at what privilege, and the
  Kryptkeeper roles that can renew, revoke or deploy it, with user counts.
- **Privilege plan**: generate a plan, list stored snapshots, read one by host, export it.

You need the `report.read` and `credential.list` permissions to read any of this. Generating a plan also needs the
permission that gates writes on the route (`discovery.manage`, held by the administrator role). The bootstrap controls
need the administrator role, as every outbound-credential change does.

## Findings

Findings are on the target type `credential`, so exceptions and the Today page work as for everything else. Only
critical and high reach Today. A finding clears the moment the fact behind it changes.

| Code | Severity | Raised when |
|---|---|---|
| `account.standing_superuser` | high | The recorded class is `root` or `sudo_all` on at least one host, and the account is not a bootstrap credential still within its expiry |
| `account.bootstrap_not_disabled` | high | A bootstrap credential expired or was retired and nobody has confirmed the account is disabled or its secret rotated at the source |
| `account.broader_than_needed` | medium | On some host the observed class is above what the plan proposes for every item there |
| `account.never_rotated` | medium | A **local** secret unchanged since it was created, older than the policy age |
| `account.secret_age_exceeded` | medium | A local secret that changed at least once, but longer ago than the policy age |
| `account.long_lived_cloud_key` | medium | A stored cloud access key (credential type `cloud_iam`) backs a crypto source: it does not expire; prefer an assumed role or a federated token |
| `account.unused` | low | No successful use for longer than the unused age (or none since creation) |
| `account.orphaned` | low | Nothing references it |

Rotation findings never apply to an account a PAM owns: Kryptkeeper does not flag rotation of what it does not control.
The ages are tenant crypto-policy fields `account_secret_max_age_days` (default 365) and `account_unused_days` (default
90). Windows classes and the plan's Kubernetes class never compare with Linux classes, so they cannot raise
`account.broader_than_needed`.

## Bootstrap credentials: a broad account used once

The easy path to a first scan is a broad account. The risk is that the hub holds a broad secret for ever. A bootstrap
credential bounds that.

1. **Mark it.** On the account page, **Mark as bootstrap**, with days to expiry: 7 by default, 1 to 30 (API:
   `PUT /api/v1/credentials/{id}/bootstrap` with `{"expires_in_days": N}`). A countdown shows on the account and on every
   target that uses it. You can extend it; each extension is audited and may not pass 30 days from when it was first
   marked. Inside its window the credential does not raise `account.standing_superuser`: it is meant to be broad.
2. **It expires, or you retire it.** At expiry the hub's scheduler (every minute, and on the first tick after a start-up,
   so a hub that was down past the expiry still acts before any job can use it) **overwrites the stored secret** and
   keeps the row with state `expired`, so references still say what they used. **Remove Kryptkeeper's copy now**
   (`DELETE /api/v1/credentials/{id}/bootstrap`) does the same early, with state `retired`. Using the credential is
   refused from the moment its time passes, even before the sweep runs.
3. **Targets block.** Every target that still points at it is Blocked with `CREDENTIAL_EXPIRED` and the reason, as for a
   missing privilege. Preflight and scan jobs fail with "bootstrap credential expired". Point the target at a replacement
   credential (see the plan below) to unblock it.
4. **Confirm it is disabled at the source.** Kryptkeeper cannot check the host's own account. Until an administrator
   confirms the account was disabled or its secret rotated there (**Confirm disabled at source**, or
   `POST /api/v1/credentials/{id}/source-disabled` with an optional note), `account.bootstrap_not_disabled` stays open.
   Who confirmed and when are recorded.

Audit records: `credential.bootstrap_set`, `credential.bootstrap_extended`, `credential.bootstrap_expired`,
`credential.bootstrap_retired`, `credential.source_disabled_confirmed`.

**What expiry destroys, and what it does not.** It overwrites the secret in the credential's row. In a SQLite file or a
Postgres table, the previous versions of that row can remain in database pages, write-ahead logs and backups until the
database is vacuumed, checkpointed and the backups age out. Treat the secret as exposed to anyone who can read the hub's
database files or backups, **and rotate or disable the account at its source**; that is what the confirmation step is
for. A credential backed by a PAM or other external source holds no secret in Kryptkeeper: expiry removes only the
reference and blocks its targets, and the PAM keeps owning the account.

## The privilege plan

**Generate plan** (API: `POST /api/v1/access/privilege-plans`) computes the smallest access that still renews every item,
per host, and stores it as a **snapshot**: tenant, creator, time, the JSON, its SHA-256 and the status `draft`. A snapshot
never changes; a new run makes a new one. It is versioned (`plan_version: 1`) so a future release can execute an approved
snapshot through the approval queue. Generating audits `privilege_plan.create` with the counts and the hash. No secret
appears in a plan.

For each host the plan shows the current account and class, the proposed account and class, the items it covers, the exact
commands, and what would be removed ("standing root on web1"). It also lists connector advice (the narrowest role for an
issuer, ITSM, SCEP or notification login, marked "check with the vendor") and, for cloud crypto sources, the read-only
policy the source needs.

| Platform | What it proposes |
|---|---|
| Linux, scan only, every recorded path readable by an ordinary account | class `none`: no sudo at all |
| Linux, anything else | class `helper`: sudo runs only the pinned helper; its scan verbs are list, stat, read-cert and listeners |
| Linux, managed install | `helper`, plus the helper's install, backup, restore, discard, config-test and reload verbs, and POSIX ACLs where a service must keep read access. **Never `chown`**: the service may then stop reading its own key |
| Windows (WinRM) | A JEA endpoint, key ACLs and a group managed service account, written as guidance and marked **not lab-proven** |
| Kubernetes | A namespaced Role and RoleBinding on the named Secrets (`get`, `update`, `patch`) |
| Cloud crypto source | The published read-only policy for the provider ([CRYPTO_POSTURE.md](CRYPTO_POSTURE.md)) |

The plan reads only what the last scan recorded, so scan first. A host with no recorded files gets `helper`, the safe
default, until a scan shows every path is readable without privilege. File readability is judged from the recorded mode
bits only: a file readable through group membership counts as not readable, so the plan errs towards the helper.

### Export

Open a snapshot and use **Export**, or `GET /api/v1/access/privilege-plans/{id}?format=json|csv|md`. JSON and Markdown
carry the same SHA-256 (also in the `X-Plan-SHA256` header); CSV has one row per host and item. Exports are audited
(`privilege_plan.export`). The latest snapshot and its hash are included in the evidence pack, and the access review and
executive reports gain an automation accounts section. MCP read tools: `list_automation_accounts` (filter by finding)
and `get_privilege_plan` (JSON or Markdown). They are read-only; there is no MCP write tool.

## Applying one host's plan by hand

Kryptkeeper runs none of this. An administrator of the host does, with the plan's Markdown open. The example below is a
Linux host whose plan proposes the account `kk-web1`. Read every command before you run it: the plan is text you are
trusting, so compare it with what you expect, and note the snapshot's SHA-256 in your change record.

1. **Create the account**, key login only: `sudo useradd -m kk-web1`, then authorize the Kryptkeeper SSH public key in
   `/home/kk-web1/.ssh/authorized_keys`. Do not give it a password.
2. **Install the helper.** Get the helper file from the target's Setup page (the privilege bundle, see
   [agentless-hardened-linux.md](../guides/agentless-hardened-linux.md)), then `sudo install -m 0755 -o root -g root kryptkeeper-helper /usr/local/sbin/kryptkeeper-helper`.
3. **Check its hash.** `sha256sum /usr/local/sbin/kryptkeeper-helper` must print the value the plan shows. The hub pins
   that hash and refuses a helper that differs. If it differs, stop and get the file again.
4. **Install the sudoers drop-in.** Save the plan's text as `/etc/sudoers.d/kryptkeeper-kk-web1`. It contains one rule,
   `kk-web1 ALL=(root) NOPASSWD: /usr/local/sbin/kryptkeeper-helper`, and nothing broader. Then
   `sudo chmod 0440 /etc/sudoers.d/kryptkeeper-kk-web1 && sudo visudo -cf /etc/sudoers.d/kryptkeeper-kk-web1`. Do not
   proceed if `visudo` reports an error.
5. **Grant read access where a service needs it, by ACL.** For each key the service reads as a non-root user the plan lists
   `sudo setfacl -m u:<uid>:r <path>`. The user is the **numeric uid** of the process that was seen reading the file, so
   no account name has to exist. Where no process was seen, the plan says "Confirm which account ... reads this" instead
   of guessing: find the account (`ps -o user= -p $(pgrep -o nginx)`) and run `setfacl` yourself. **Never `chown`.**
6. **Test the config and reload through the helper**: the two commands the plan lists, for example
   `sudo /usr/local/sbin/kryptkeeper-helper config-test nginx` then `... reload nginx` (the helper knows nginx, apache,
   haproxy and tomcat; for another server type the plan proposes none). Run them as the new account.
7. **Switch Kryptkeeper to the new account.** Create a credential for `kk-web1` with mode **helper**, point the target at
   it, press **Test credential** (it checks SSH login, sudo, the helper's presence and hash, and each verb), then run a
   scan and, for a managed install, a renewal.
8. **Retire the old account.** Remove its sudo rights or disable it on the host. If it was a bootstrap credential,
   confirm it disabled at source in the console.
9. **Generate a new plan** after the next scan. The host should no longer be listed under `account.broader_than_needed`.

The container-lab record shows every command applying as written and a renewal working through the helper account. Its
first run found that the plan named a service user that does not exist on that distribution (the process's technology,
`nginx`, instead of the account it ran as); the plan now uses the numeric uid that was observed, adds no ACL for a root
process, and says so when no process was seen. An ACL for a service that reads its key as a non-root uid is covered by unit
tests only, not yet by a lab run.

## Why 1.5 never applies the plan

Observing is safe on a host you manage; changing accounts on it is not, until an approver can see exactly what will be
run. 2.0 will execute an approved snapshot through the approval queue, with a second person approving, a renewal checked
with the narrow account before the old one is retired, and rotation of the secrets Kryptkeeper stores. Until then the
plan is a reviewed document, and the immutable snapshot with its hash gives that later step something fixed to approve
(D-334, D-341, D-356). Kryptkeeper is not a general password vault and will store only its own automation accounts.

## Limits

- Facts are as old as the last scan, and last use has hourly resolution.
- Secret age is approximate for credentials that existed before 1.5, and unknown for PAM plugin sources.
- The WinRM privilege class is not recorded; the Windows plan is guidance and not lab-proven. Kubernetes and appliance
  hosts show no sudo class.
- The plan does not read a cloud role's attached policy; it shows the read-only policy the source needs.
- A plan covers only items a scan has found.
- Bootstrap expiry destroys Kryptkeeper's copy only (see above).

## Related

- [agentless-hardened-linux.md](../guides/agentless-hardened-linux.md): the helper, the sudoers modes and the privilege bundle.
- [CREDENTIAL_SOURCES.md](CREDENTIAL_SOURCES.md): Vault, OpenBao and PAM plugin sources.
- [CRYPTO_POSTURE.md](CRYPTO_POSTURE.md): the read-only cloud policies.
- [ROADMAP.md](../ROADMAP.md): stepping down and rotating (2.0).
