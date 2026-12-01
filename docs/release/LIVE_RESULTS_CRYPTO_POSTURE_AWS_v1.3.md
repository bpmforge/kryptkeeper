# Live results: crypto posture on AWS's emulator, 1.3

**Status: passed, 7 of 7 checks, 2026-12-01.** Run on `main` at `935520bf` on the emulator box with
`bash tests/live/crypto-posture-aws/run.sh`; it printed `ALL CHECKS PASSED` and exited 0. No assertion was changed.
An earlier run on `b7edc3c5` passed 5 of 7; the two failures were a harness gap (the signing key had no alias) and
a product fix (`last_run_at` kept whole seconds), both fixed before this run. Emulator only: no real AWS account.

| Item | Result |
|---|---|
| Date, commit | 2026-12-01, `935520bf` (merge of PR 74), Go 1.27.4 |
| Emulator | aws-emulator 1.0.512 (2026.11.18, commit `1591f1d9`), SigV4 on, loopback only |
| Services inventoried (9) | pass (18.42s for the whole test) |
| What a key protects (8 relations) | pass |
| Findings raised | pass: `key.rotation_disabled` 1, `resource.unencrypted` 2, `secret.rotation_disabled` 2 |
| Rerun adds 0 | pass |
| Removed resource retired | pass (`DeleteBucketEncryption` worked) |
| Refused service retires nothing | pass (1.73s; the proxy leg accepted the SigV4 Host) |
| No request built from a response hostname | pass |

## Not provable on the emulator
1. `GetEbsDefaultKmsKeyId` answers 501: unit fixture.
2. A default-encrypted volume has no `KmsKeyId`: unit fixture.
3. `GetKeyRotationStatus` succeeds on an asymmetric key: the collector never asks.
4. `LastRotatedDate` is set on an unfinished rotation: stuck rotations are read from version stages.

## Real accounts
AWS, Azure and Google Cloud runs on real accounts are ROADMAP rows under "Needs an account".
