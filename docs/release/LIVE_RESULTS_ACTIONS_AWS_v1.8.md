# Live results: acting on AWS's emulator, 1.8

**Status: passed, 25 of 25 checks plus 2 named skips, 2026-12-05.** Run with `bash tests/live/actions-aws/run.sh` on the lab runner (Ubuntu 24.04, x86_64, Go 1.27.4); it printed `ALL CHECKS PASSED` and exited 0. The run was on `main` (1.8.0) plus one harness-only edit. No assertion was relaxed and no product code changed.
This is an emulator run. It is **not** a real-account run: the Preview label on acting stays (see `PREVIEW_REGISTER.md`).

A first run of the same code also passed 25 of 25 in 335 seconds. One evidence string was wrong in it: D01 said "the harness bent 0 verify reads" because the counter was read after it had been reset. The counter is now read before the reset (`tests/live/actions-aws/actions_aws_live_test.go`); the second run, recorded here, reports 16. The check itself asserts state, writes and key, not the counter, so the verdict did not change.

| Item | Result |
|---|---|
| Date, code | 2026-12-05, `main` at 1.8.0 plus the D01 evidence fix, Go 1.27.4 |
| Emulator | aws-emulator 1.0.1046 (release 2026.12.04, commit `b781565b`), the signed Debian package (signature checked against AWS's published key fingerprint), run from an extracted temporary directory, SigV4 on, loopback only, telemetry off |
| Duration | about 5.5 minutes for the whole test |

## Results

| Row | What | Result | Evidence |
|---|---|---|---|
| A01 | emulator answers; keys and buckets created with the SDK | PASS | 6 keys (rotation off) and 2 buckets (AES256 rule) created; emulator Version: 1.0.1046 Release date: 2026.12.04 Commit: b781565bf7905b502dfd7e495b136ef677cac3cc |
| A02 | hub started on the harness proxy; source refreshed; assets found | PASS | endpoint is the harness proxy (a loopback port); 8 assets inventoried; the 8 target resources found |
| A03 | settings: tenant enabled by a second user, write credential attached, source enabled | PASS | tenant switch needed a second approver (alice proposed, bob approved); write credential attached, default key set, source enabled |
| B01 | enable_rotation: dry run reads only, plan hash returned, no write forwarded | PASS | dry run answered 200 with plan hash 5a7e4072f251...; 0 writes forwarded; key still off |
| B02 | enable_rotation: proposal filed, nothing written before approval | PASS | proposal act-96aec8644a46ab16ce3dd454 filed by alice with plan hash 53481e12cf96...; 0 writes, key still off |
| B03 | enable_rotation: second user approves, run done, verify ok, key rotating | PASS | bob approved with the plan hash; run run_fb7da93718af31f27b622a51 state=done error_class="" steps=1 undo_steps=0 verify={ok=true mismatches=[]}; key rotating every 365 days; write ops [EnableKeyRotation] |
| B04 | enable_rotation: undo proposal approved by a second user, rotation back to the prior state | PASS | undo is a new proposal (alice) approved by bob; run run_025062ebf21a8fb68f7400e7 state=done error_class="" steps=1 undo_steps=0 verify={ok=true mismatches=[]}; key rotation is off again |
| C01 | default_encryption.set: dry run reads only | PASS | dry run answered 200 with plan hash 636eb46398e9...; 0 writes; bucket still AES256 |
| C02 | default_encryption.set: proposed, approved by a second user, run done, bucket default on the KMS key | PASS | proposal act-a041306d222b5197c992a0c7 approved by bob; run run_d593a6affea6d3a5d4dc7514 state=done error_class="" steps=1 undo_steps=0 verify={ok=true mismatches=[]}; bucket default is aws:kms on the chosen key; write ops [PUT:encryption] |
| C03 | default_encryption.set: undo approved, prior default (AES256) restored | PASS | undo approved by bob; run run_254021b2733a8b5b440b7b22 state=done error_class="" steps=1 undo_steps=0 verify={ok=true mismatches=[]}; bucket default is AES256 again |
| D01 | verify failure on enable_rotation: automatic undo, rolled_back, a real disable write, key off | PASS | the harness bent 16 verify reads to say disabled while the key really was on; run run_a2dbb706b74ecac20f247aa3 state=rolled_back error_class="verify_failed" steps=1 undo_steps=1 verify={ok=false mismatches=[rotation_enabled rotation_period]}; mismatches [rotation_enabled rotation_period]; writes [En... |
| D02 | verify failure on default_encryption.set (second client resets it): automatic undo, rolled_back | PASS | a second client reset the default after the hub's write; run run_103bcfd071ff7d763346de43 state=rolled_back error_class="verify_failed" steps=1 undo_steps=1 verify={ok=false mismatches=[algorithm key_arn]}; mismatches [algorithm key_arn]; bucket is AES256; the undo found the prior state already in p... |
| E01 | kill switch while a step is parked: no forward step, rolled_back, kill_switch, no write | PASS | the first step was parked at the provider, the hub killed and restarted with KRYPTKEEPER_ACTIONS_DISABLED=true; run run_22707eae5ebdb254cc43ff0b state=rolled_back error_class="kill_switch" steps=0 undo_steps=0 verify={none}; 0 writes forwarded; key still off |
| E02 | kill switch set: a new proposal is refused and the settings say so | PASS | a new proposal answers 409 not_enabled while the hub runs with the switch set; GET /actions/settings reports kill_switch true |
| E03 | kill switch set while a run is rolling back: the rollback still runs and the key ends off | PASS | verify failed, the undo write was parked while the key was still on, the hub was restarted with the switch set; run run_be289bfd73e8efc047fc09bf state=rolled_back error_class="verify_failed" steps=1 undo_steps=1 verify={ok=false mismatches=[rotation_enabled rotation_period]}; the rollback finished a... |
| F01 | self-approval refused | PASS | alice approving her own proposal answers 403: forbidden (the proposer cannot approve their own action) |
| F02 | mcp-agent approval refused | PASS | the mcp-agent role approving answers 403: forbidden (the mcp-agent role may only propose actions (POST /api/v1/pending-actions)) |
| F03 | stale plan hash (and a missing hash) refused | PASS | bob presenting the hash of an earlier dry run answers 409 (plan_changed (the plan changed since it was proposed or differs from the hash you approved)); presenting none answers 400 (plan_hash_required (approve must carry the plan hash the approver saw)) |
| F04 | edited stored plan refused | PASS | after the stored plan was edited (hash left alone), bob presenting the original hash answers 409: plan_changed (the plan changed since it was proposed or differs from the hash you approved) |
| F05 | refusals changed nothing: proposals still pending, no run, emulator untouched | PASS | after each refusal the proposal was still pending, runs stayed at 8, 0 writes were forwarded, the key is off |
| G01 | leak: marker and secret absent from the database and every data-directory file | PASS | 5 files under the data directory scanned as raw bytes (database, -wal, key and CA files): no hit |
| G02 | leak: absent from the audit rows | PASS | 1010940 bytes of audit rows (every page of GET /audit) scanned: no hit |
| G03 | leak: absent from run, pending-action, settings and credential answers, and from provider traffic | PASS | 1916081 bytes of API answers (runs with plans, pending actions, settings, credential list, every response of this run) scanned: no hit; the marker was never sent to the provider |
| G04 | leak: absent from the hub log | PASS | 165321 bytes of hub log scanned: no hit |
| G05 | leak scan positive controls: the planted marker is in use, the scanners find known strings | PASS | the write credential row exists in the store, 9 writes were made under it, and the scanners found a known run id in the database and API answers and an action audit row (run id in the hub log: true) |
| H01 | crypto.key.rotate_now | SKIP | no executor ships in 1.8: RotateKeyOnDemand has no undo (D-383), so the registry does not hold crypto.key.rotate_now |
| H02 | OpenBao transit key rotation | SKIP | out of 1.8: no Vault action type ships; the OpenBao proof moves with that action type |

25 pass, 0 fail, 2 named skips.

## Not proven here

1. IAM: the emulator does not enforce policies. That the least-privilege write policy is enough, that a too-wide credential is refused, and that a revoked or throttled credential behaves are untested here.
2. Key policies and grants: a key whose policy denies the writer, S3 writers without `kms:GenerateDataKey`, cross-account keys.
3. Quotas, throttling and real eventual consistency (the emulator is immediately consistent).
4. Real accounts, multiple regions, multi-Region keys, imported or custom-store keys, HSM tiers.
5. The kill switch is proved by restarting the hub with the variable set, the only way the product lets it change.
6. `crypto.key.rotate_now` (no executor in 1.8), Azure and Google Cloud executors (recorded responses only), the OpenBao transit proof.
7. The leak scan covers what the harness can reach; it shows no plaintext marker, not that the encryption is sound.

## Real accounts
An AWS run on a real account is a ROADMAP row under "Needs an account".
