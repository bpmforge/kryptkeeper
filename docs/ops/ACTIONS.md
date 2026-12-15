# Acting on a finding: operator guide (preview)

Kryptkeeper 1.8 can change two things in your cloud accounts (1.9 adds three types for Linux hosts and stored
credentials, section 13), and only after a second person has read the exact plan
and approved it. Everything else in Kryptkeeper still only reads. This guide is for the people who run the hub and
the people who approve changes.

This is marked **Preview**. AWS has been run against AWS's emulator only. Azure Key Vault and Google Cloud have been
run against recorded responses that follow each provider's API reference. None has run on a real account yet, so
each cloud type stays Preview until that run is recorded (see [PREVIEW_REGISTER.md](../release/PREVIEW_REGISTER.md)
and the [roadmap](../ROADMAP.md)).

Provider pages, with the exact policy to create for the write credential:

- [AWS](actions/aws.md)
- [Azure Key Vault](actions/azure.md)
- [Google Cloud](actions/google-cloud.md)
- [Vault and OpenBao AppRole](actions/approle.md) (1.9, rotation)

## 1. What it does

| Action type | Where | What changes | Undo |
|---|---|---|---|
| `crypto.key.enable_rotation` | AWS KMS, Azure Key Vault, Google Cloud KMS | Turns on automatic rotation of one key | Puts back the rotation setting the key had |
| `crypto.default_encryption.set` | Amazon S3, Google Cloud Storage | Sets the bucket's default encryption to the customer-managed key you chose, for **new writes only** | Puts back the bucket's earlier default |

That is the whole list for 1.8. It does not:

- **Rotate a key now.** `crypto.key.rotate_now` is not in 1.8. No provider offers a call that undoes a rotation, and
  every action in 1.8 must be undoable. See decision D-389 and the roadmap.
- **Act on Vault or OpenBao.** They have no action type in 1.8.
- **Re-encrypt data that is already stored.** Only new writes use the new default key.
- **Destroy a key, schedule a deletion, change a key policy, or grant anyone access.**
- **Change more than one resource in one proposal.** There are no bulk actions.
- **Act without an approved proposal.** There is no schedule, no "approve all", and no unattended mode.

## 2. Concepts

**Finding and suggestion.** A finding that has a fix carries a suggested action, worked out from your crypto policy
(never from a model). You can also propose by hand for any asset the source lists.

**Dry run and plan.** Proposing first runs a read-only dry run. It reads the resource's current state with the read
credential and builds a **plan**: the resource, the state now, the state expected afterwards, the provider calls in
order, and the undo. The plan is stored and given a SHA-256 hash. Nothing has changed yet.

**Approval.** A second person opens the same plan and approves it. The approval request must carry the plan hash the
approver saw. If the stored plan no longer matches that hash, the answer is 409 and nothing runs. A plan older than one
hour is refused as stale: propose again to get a fresh plan. A proposal that nobody approves expires after 24 hours
(`ACTION_PROPOSAL_TTL_HOURS` changes it).

**Run.** An approved proposal becomes a **run**. Approving answers `202` with the run id, because the change happens in
a background worker, not inside the request. Each step is numbered and safe to repeat, so a run survives a hub restart
and resumes at the last recorded step.

**Verify and automatic undo.** After the last step the hub reads the resource back with the **read** credential and
compares it with the plan. It retries for up to 30 seconds, because some providers are eventually consistent. If the
check fails, a step fails, or the kill switch is set during the run, the plan's undo runs by itself. The approval
covered it. A run ends in one of these states:

| State | Meaning |
|---|---|
| `done` | Every step ran and the check passed |
| `rolled_back` | Something failed and the undo restored the earlier state |
| `precondition_failed` | The resource had changed since the plan was made; nothing was changed |
| `needs_attention` | The undo also failed. Look at the resource by hand. See section 10 |
| `cancelled` | The run was refused at its start (the plan did not match the approved hash, or it had gone stale) before any step ran |

Others (`approved`, `running`, `verifying`, `rolling_back`) are in progress.

**Reversibility classes.** Class A means the earlier state is recorded and restoring it is a listed step. Class B means
a new object is made and the old one kept. Class C means irreversible, and the registry refuses it. Both 1.8 types are
class A.

## 3. Switches, from outermost to innermost

| Switch | Default | Who changes it | Effect |
|---|---|---|---|
| `KRYPTKEEPER_ACTIONS_DISABLED` | unset | Whoever runs the hub, in its environment | Beats every setting. Cannot be changed through the API |
| Tenant switch | off | A tenant admin, then a second approver | No proposal, approval or run for the tenant while off |
| Source switch (`act_enabled`) | off | A tenant admin or a holder of `key.manage` | A source acts only while on |
| Write credential on the source | none | A tenant admin or a holder of `key.manage` | A source cannot be switched on without one |

All of these are off on a fresh install and after an upgrade. An upgrade does not give the hub a new power.

The gate is checked in this order: kill switch, tenant, source, write credential. It runs when you ask for a plan or
file a proposal, and again each time a run step takes the write credential (the kill switch is also read before every
step). The answer names the missing setting, for example
`not_enabled (source_disabled): missing act_enabled on the source`. An approval does not re-check the tenant and source
switches itself: if one has been turned off since the proposal was filed, the run fails at its first step, before it
changes anything.

## 4. Turn it on

1. **Create a write credential** in the provider (section 5), and store it in Kryptkeeper's credential store as its own
   credential. It must be a **different credential from the source's read credential**. The API refuses the same
   reference for both, and refuses a credential from another tenant.
2. **Attach it** to the source:

   ```
   PUT /api/v1/actions/sources/{source_id}/write-credential
   {"write_credential_ref": "<credential id>"}
   ```

   The reference is the id of a stored credential, never the secret. No route accepts or returns a secret value.
3. **Choose targets** where the type needs them (a source takes one key for all of its buckets):

   ```
   PUT /api/v1/actions/sources/{source_id}
   {"default_key_ref": "<key ARN or key resource name>", "rotation_period_days": 365}
   ```

   `default_key_ref` is the customer-managed key that `crypto.default_encryption.set` should make the bucket default.
   `rotation_period_days` is used by AWS only in 1.8 (90 to 2560 days, 365 if unset). Azure and Google Cloud use a fixed
   90 days. See section 11.
4. **Turn the tenant on.** A tenant admin sends `PUT /api/v1/actions/settings {"tenant_enabled": true}`, or ticks
   **Allow actions for this tenant** on the Actions page. This does not switch anything on. It files a proposal of type
   `actions.enable` and answers `202` with the proposal id. A second person with an approver role approves it in the
   normal approval queue. Only then does the tenant switch turn on. That is deliberate: the first thing the queue
   approves is the permission to use it.
5. **Turn the source on:** `PUT /api/v1/actions/sources/{source_id} {"enabled": true}`.

Turning the tenant off, switching a source off and detaching a credential take effect at once and need no approval.
Detaching a credential also switches that source off.

Only an administrator changes the tenant switch. A tenant admin or a holder of `key.manage` manages sources and
credentials. Reading the settings needs `key.manage` or `report.read`.

## 5. The write credential

The read credential that collects your inventory stays read-only. Acting needs a second, narrower identity whose only
power is what the two action types need, limited to **named** keys and buckets. The hub resolves it for each run, keeps
it in memory for that run, and never writes it to a plan, a run record, a log line or an audit row.

| Provider | Stored credential type and payload | Policy |
|---|---|---|
| AWS | `cloud_iam`: `{"access_key_id": "...", "secret_access_key": "...", "session_token": "..."}` (token optional). The hub never falls back to an ambient identity for actions | [actions/aws.md](actions/aws.md) |
| Azure | `cloud_iam`: `{"tenant_id": "...", "client_id": "...", "client_secret": "..."}` or a ready token | [actions/azure.md](actions/azure.md) |
| Google Cloud | `cloud_iam`: `{"service_account_json": "..."}` or a ready token | [actions/google-cloud.md](actions/google-cloud.md) |

The provider pages publish the narrowest policy we know to work, and mark every permission string that is not yet
confirmed against the provider. Where a provider cannot narrow a permission to what we use (Google bucket update,
Azure access policies), the page says so in plain words.

**Test write access.** `POST /api/v1/actions/test-write-access {"source_id": "..."}` (needs `key.manage`) is meant to compare the identity's
policy with the published one and answer `matches`, `wider` (with the extra permissions) or `cannot_tell`. **In 1.8 no
provider probe is connected, so it always answers `cannot_tell`.** The console runs this test inside the propose dialog and shows the answer. Treat the provider page as the check and review
the role yourself. A probe for AWS is on the roadmap.

## 6. Propose, approve, run, undo

**Propose.** On the Actions page (Crypto estate in the sidebar), **Propose a fix**, or:

```
GET  /api/v1/actions/suggestions?asset_id=<asset>      what the findings suggest
POST /api/v1/actions/dry-run    {"asset_id": "...", "action_type": "..."}      plan and hash, no proposal
POST /api/v1/actions/proposals  {"asset_id": "...", "action_type": "...", "rationale": "..."}
```

The hub finds the source and the resource from its own inventory; a client can never name a resource the source does
not list. A plan can carry a blocking **warning**; the console makes the approver accept it before the approve button works. For S3 it is
`cannot_confirm_writers_can_use_key`: the read credential could not see that the people and services who write to the
bucket may use the new key, and a writer without that right will fail to upload once the default changes.

**Approve.** The approver reads the plan (before and after state, calls in order, undo, class) and approves:

```
POST /api/v1/pending-actions/{id}/approve
{"plan_hash": "<hash shown in the plan>"}
```

- The proposer cannot approve their own proposal, with a second key, a delegate or otherwise.
- Approvers hold the `pki-admin` or `pki-operator` role. The MCP agent role cannot approve.
- The break-glass override refuses acting types: a break-glass sign-in cannot run a cloud change.
- A tenant with one person has no way to approve anything. The API answers `no_second_approver` and says
  why. (The console tells a proposer that a second person has to approve, but does not yet word this case separately.)
- The default quorum is one approver. To require more, set `APPROVAL_QUORUM_POLICY`, for example
  `crypto.key.enable_rotation=2/3`. A misspelled acting type in that setting stops the hub at start.

**Follow the run.** `GET /api/v1/actions/runs` and `GET /api/v1/actions/runs/{id}` show the state, the plan the approver
approved, each step with an error class, the verify result (field names only, never values) and any undo. The console
shows the same as a timeline, and a banner while any run is in progress.

**Undo a finished run.** A run that failed was already undone. For a `done` run, **Undo** (or
`POST /api/v1/actions/runs/{id}/undo`) files a **new proposal** of the same type whose plan is the inverted plan. It
needs its own approval, like any other. It is offered for 24 hours after the run finishes (`rollback_grace_hours`),
and the roles `mcp-agent` and `requester` cannot propose it.

## 7. Kill switch

Set `KRYPTKEEPER_ACTIONS_DISABLED=1` in the hub's environment and restart it. Any value other than empty or an explicit
false counts as set, so a typo cannot leave acting on.

While it is set:

- the approval executors for acting types are not registered, so an approval cannot start a run;
- proposals, dry runs and attaching or enabling anything answer `not_enabled (kill_switch)`;
- the settings and runs routes still answer, so you can see the state, switch things off and detach credentials;
- a run that was unfinished at the restart is picked up by the worker, stops at its next step boundary and **undoes**.
  The undo is allowed to finish. To cut an undo off as well, detach the source's write credential.

The environment of a running process does not change, so "set it" means "set it and restart". The Actions page shows a
red banner while it is set.

## 8. Limits

| Limit | Default | How to change |
|---|---|---|
| Open proposals per source | 5 | `actions.max_open_per_source`, or `KRYPTKEEPER_ACTIONS_MAX_OPEN_PER_SOURCE` (1 to 50) |
| Runs per source per rolling 24 hours | 3 | `actions.max_runs_per_day_per_source`, or `KRYPTKEEPER_ACTIONS_MAX_RUNS_PER_DAY` (1 to 50) |
| Rollback grace (undo of a done run) | 24 hours | `actions.rollback_grace_hours`, or `KRYPTKEEPER_ACTIONS_ROLLBACK_GRACE_HOURS` (1 to 168) |
| Observation window | 7 days | `actions.observation_window_days` (1 to 90); step-down only: after it an unused host is reported as awaiting first use |
| One resource per proposal | fixed | A plan that names more than one resource is rejected |
| One open proposal or active run per resource | fixed | |
| Proposal expiry | 24 hours | `ACTION_PROPOSAL_TTL_HOURS` |
| Plan freshness | 1 hour | fixed |

Change a numeric limit with `PUT /api/v1/config/{key}`. The settings route lists the limits but does not change them, and in this release the Limits form on the Actions page
sends them to that route and is refused, so use the config route.
A value out of range reads as the default, never as a wider limit. A refused proposal answers `429` and names the cap.

The open-proposal cap is checked inside one hub. Two hubs sharing a database can each pass the check at the same time;
the unique active-run guard in the database still stops a second run on one resource. See the roadmap.

## 9. What is audited

Every change leaves an audit row with identifiers and states, never key material, secret values, a credential or a
provider's own error text:

| Audit action | When |
|---|---|
| `action.settings.read`, `action.settings.update`, `action.settings.enable_propose`, `action.settings.tenant_enable`, `action.settings.tenant_disable` | The tenant switch and who approved it (the approval id is recorded) |
| `action.source.read`, `action.source.update`, `action.source.targets.update` | Source switch, default key and period |
| `action.source.write_credential.attach`, `action.source.write_credential.detach` | The credential reference (an id) |
| `crypto_action.suggest`, `crypto_action.dry_run`, `action.propose` | Suggestions, plans and proposals, with the plan hash |
| `action.approve` | Approval, with the refusal reason when denied |
| `action.run.list`, `action.run.read`, `action.run.undo_propose` | Reading runs and proposing an undo |
| `action.run.needs_attention` | A run whose undo failed |
| `action.run.step_failed`, `action.run.verify_failed`, `action.run.verified` | Host and credential runs (1.9): a failed step with its error class, the verify result with the names of fields that differ |
| `access.stepdown.*`, `access.credential.*` | What the step-down and rotation executors did to a host or a credential, by id and state word |
| `crypto_source.test_write_access` | A write-access test |

The run record is the detailed history: the frozen plan, each step with its error class, the verify result and the
undo. It is available through the runs API for as long as the hub keeps it.

## 10. Troubleshooting

| You see | Cause and fix |
|---|---|
| `not_enabled (kill_switch)` | `KRYPTKEEPER_ACTIONS_DISABLED` is set. Unset it and restart |
| `not_enabled (tenant_disabled)` | The tenant switch is off. Turn it on (section 4, step 4) and have a second person approve |
| `not_enabled (source_disabled)` or `(no_write_credential)` | Attach a write credential, then enable the source |
| `write_credential_same_as_read` | Use a separate identity for writing |
| `unknown_write_credential` | The reference does not exist or belongs to another tenant |
| `no_second_approver` | Nobody else holds an approver role in this tenant. Add an approver |
| `self_approval` | You proposed it. Ask someone else |
| `plan_hash_required` | The approval did not carry the hash. Send `plan_hash` |
| `plan_changed` | The stored plan differs from the hash you sent. Read the plan again |
| `plan_stale` | The plan is over an hour old. Propose again |
| `proposal_expired` | Over 24 hours. Propose again |
| `429` with `open_proposals_per_source`, `runs_per_day_per_source` or `one_open_run_or_proposal_per_resource` | A cap. Approve or reject open proposals, wait, or finish the active run |
| `unsupported_target` (422) | The action type does not apply to that kind of asset (for example a bucket action on a key) |
| `ineligible` (422) | The dry run found the resource cannot take this action: a key that is not customer-managed or symmetric, an imported key, a multi-Region replica, an alias instead of a full key ARN, a key in another Region than the bucket, a dual-region bucket, or (Azure) a key whose current version is older than the rotate time |
| `nothing_to_do` (409) | The resource already has the state the action would set |
| `not_configured` (409) | No target key is chosen for the source. Set `default_key_ref` (section 4, step 3) |
| `access_denied` or `credential_rejected` (502) on a dry run | The **read** credential cannot read what the plan needs, or the provider rejected it |
| `throttled` (503), `timeout` (504), `plan_failed` (502) | The provider throttled, timed out or failed the dry run. Retry |
| `precondition_failed` | The resource changed after the plan was made. Nothing was changed. Propose again |
| A step fails with error class `step_error` and the run is `rolled_back` | The run record never carries the provider's own message. Look in the provider's audit trail for the denied call. Usual causes: the write policy lacks a permission, or (AWS) the key policy does not let the role act. Do not widen the role beyond the provider page |
| Run `rolled_back` and the verify result lists field names | The provider did not show the expected state within 30 seconds (or the read-back itself failed, which shows as `verify_error`). The hub undid the change. Check the provider's own audit trail |
| Run `needs_attention` | The undo failed too. The audit row `action.run.needs_attention` names the run and resource. Read the resource at the provider and put the setting back by hand. In 1.8 there is no finding or notification for this, so watch for the audit row |

## 11. Known limits of 1.8

- **Azure** needs the key's current version to be younger than the rotate time (90 days). On an older key the plan is
  refused, because the vault might rotate at once and a rotation cannot be undone. A per-source period is on the roadmap.
- **AWS** key rotation covers customer-managed, symmetric encryption keys that are not imported, not in a custom key
  store and not multi-Region replicas (act on the primary). Setting the rotation again recalculates the next rotation
  date, so an undo restores the setting and not the date.
- **S3** default encryption uses the full key ARN (an alias is refused) and needs the key in the bucket's Region.
  Dual-layer encryption and directory buckets are out of scope. Writers to the bucket need permission to use the new
  key, and Kryptkeeper cannot always see whether they have it (the plan warns).
- **Google Cloud Storage** default encryption refuses dual-region buckets, and refuses unless the key is in the bucket's
  location and the Cloud Storage service agent can already use it. Kryptkeeper never grants that role.
- **The write credential for Google buckets cannot be narrowed to the encryption field.** `storage.buckets.update`
  also lets its holder change lifecycle rules and versioning on that bucket. Bind it to the named bucket only.
- **Azure vaults on the legacy access-policy model** cannot be limited to named keys. Use the role-based model.
- The settings route applies several source changes in order and stops at the first refusal. Earlier ones stay applied
  and are audited one by one.

## 12. What it will not do

Kryptkeeper will never read a key's material or a secret value, decrypt or re-encrypt your data, edit a key policy or
a role, create or delete a key, or turn on a source that has no write credential of its own. It changes exactly the one
resource named in the plan the approver saw, and it says so before it starts.

## 13. Host and credential actions (1.9)

Three more types act on a Linux host or a credential Kryptkeeper stores. They are class B: the old object is kept for a
stated time, so each can be undone while that time runs. All three are off by default and need the tenant switch
(section 3); they have **no source and no write credential**, so the source switch and write credential do not apply.

**Preview** (see the [preview register](../release/PREVIEW_REGISTER.md)): `access.stepdown.apply`,
`access.credential.retire`, and `access.credential.rotate` of an SSH key or a Linux password. Rotating an AppRole secret
id is not Preview. A dry run and a run answer `preview`, and the console shows the label.

| Type | Resource (`resource_id`) | What it does |
|---|---|---|
| `access.stepdown.apply` | A managed Linux target | Creates a narrow account on the host, tests a renewal with it, switches the target to it, observes the first real use, then keeps the privileged credential until you retire it |
| `access.credential.rotate` | A stored SSH key, Linux password or AppRole secret id | Creates the new secret, stores it as the next version, logs in with it, removes the old one after the grace period |
| `access.credential.retire` | A stored credential no target uses any more | Deletes Kryptkeeper's stored copy of the replaced privileged credential (it never contacts the host). It has no undo: the copy is destroyed |

**Observation (step-down).** The first renewal or deployment with the narrow account decides: success marks the host
`verified`; a failure of the account (login, elevation, write or reload) switches the target back to the privileged
credential. Only a renewal or deployment verifies: rotating the narrow credential, or any other login with it, does
not. The observation window (section 8) does not end this. After it, a host with no use stays `observing` and the
step-down report marks it `awaiting_first_use`; its first use counts whenever it comes. Retire needs `verified`. A
privileged credential that has a bootstrap expiry (D-357) is still destroyed at that expiry, verified or not; after
that the target cannot be switched back, and a host not yet verified shows `privileged_expired_unverified`.

Propose with `resource_id` instead of `asset_id`:

```
POST /api/v1/actions/proposals  {"resource_id": "<target or credential id>", "action_type": "access.stepdown.apply"}
```

**Gate.** At propose and at approve the hub checks, in this order: the kill switch; the tenant switch; that the
resource exists in your tenant (another tenant's id answers 404); that the target is not **Blocked**; the daily run
cap for the resource; and that no run or open proposal holds the resource **or one it overlaps** (a credential and the
hosts that use it overlap, so a rotation and a step-down of the same host never run together). A lookup that fails
refuses. A tenant has at most 10 open host and credential proposals. Break-glass and the MCP agent cannot approve these
types; an MCP agent may propose them.

**Undo.** `access.stepdown.apply` and `access.credential.rotate` define an undo. For these, **Undo** on a done run files
a new proposal whose plan puts the old state back, with its own approval. The window is the shorter of the rollback
grace (24 hours) and the time the old object is kept (`retain_until` in the plan). Undoing after that time is refused
before any step runs, and nothing changes. An undo run cannot itself be undone, and one that fails ends
`needs_attention`. `access.credential.retire` has no undo.

**Scheduled rotation.** The rotation scheduler proposes `access.credential.rotate` for a credential older than its
limit. It only proposes: a second person still approves, and nothing runs for a tenant that has not switched actions on.

Provider page: [Vault and OpenBao AppRole](actions/approle.md). The step-down account, sudoers and ACL rules are in
the step-down plan the approver reads.

## See also

- [CRYPTO_POSTURE.md](CRYPTO_POSTURE.md): the read-only inventory these actions start from
- [KEY_ROTATION.md](KEY_ROTATION.md): rotating Kryptkeeper's own CA keys, a different thing
- [Release notes 1.8.0](../release/RELEASE_NOTES_v1.8.0.md)
- [Release notes 1.9.0](../release/RELEASE_NOTES_v1.9.0.md)
