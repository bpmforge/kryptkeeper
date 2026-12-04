# Live acting proof on AWS's emulator (W46-15, AWS leg)

`bash tests/live/actions-aws/run.sh` on the emulator box (the Linux machine with the `aws-emulator` package). Never in PR CI.
Written but not yet run: it compiles and vets, and its skip path works; the first real run is the one that counts.

## Reproduce

1. Install `aws-emulator` (Linux package, <https://docs.aws.amazon.com/emulator/latest/userguide/getting-started-linux.html>). `KK_AWS_EMULATOR_BIN` names another binary.
2. Needs on PATH: `go` (1.27, as `go.mod`), `curl`, a free loopback port range. No podman, no container: the emulator and the hub run as host processes.
3. From a checkout of this branch: `bash tests/live/actions-aws/run.sh`.
   - `lib/aws-emulator.sh` starts the emulator (telemetry off, SigV4 on, 2 GiB cap) and exports `AWS_ENDPOINT_URL` (`https://127.0.0.1:<port>`), the per-run credentials and `AWS_CA_BUNDLE`.
   - The Go test refuses any endpoint that is not `https://` on loopback and does not answer `/__admin/health`.
   - It builds the hub from this checkout (`go build ./cmd/kryptkeeper`) and starts it on a temp data directory with two named `pki-admin` principals (alice, bob) and one `mcp-agent` principal from `APP_API_KEYS_JSON`. The bootstrap token and keys minted with it can propose but never approve, so approvers are named keys.
   - The hub gets no AWS environment. It trusts the emulator CA plus the harness proxy's certificate (`SSL_CERT_FILE`), and `KRYPTKEEPER_CRYPTO_SOURCE_ENDPOINT_ALLOW` lists only the proxy.
   - About 8 to 12 minutes in total: two verify failures wait out the 30 second verify window, and every run waits for the runner's 5 second poll.
4. Output: `PASS:`, `FAIL:` and `SKIP:` lines as the checks finish, then a markdown results table (same table is written to `$KK_ACTIONS_RESULTS_OUT`, default a temp file), then `ALL CHECKS PASSED` or `FAIL: see above` (exit 1).
5. Without the emulator: a named SKIP table for every check and exit 0 (checked on a machine without it). Running the Go test directly without `KK_LIVE_ACTIONS_AWS=1` is a plain `t.Skip`. There is no build tag; like the other live harnesses it is gated by the environment variable.

## How it is built, and why

The hub is the shipped binary and the API is real HTTP, because approval (second user, self-approval refusal, plan-hash binding) and the worker wiring live in `package main` and the unexported approve handler. A TLS pass-through run by the test sits between the hub and the emulator (the source's `endpoint_url` is the proxy). It does four things and nothing else:

- records every forwarded call, so "a dry run wrote nothing" and "the kill switch let nothing through" are counted, not assumed;
- parks the next call of one operation without forwarding it (the held call is dropped when the hub is killed);
- runs a hook after a write has been forwarded and before the answer returns (a second client changing state between execute and verify);
- while a run on one named key is in `verifying` (it asks the hub's database), answers `GetKeyRotationStatus` with rotation disabled, so verify disagrees with a key that really is on and the automatic undo has real work to do. Once the run is `rolling_back` the proxy stops bending, so the undo sees the truth.

The kill switch is read from the hub's environment only (`KRYPTKEEPER_ACTIONS_DISABLED`; no API, config key or database row changes it). So "flipped mid-run" means: kill -9 the hub while a run is mid-way, restart it on the same data directory with the variable set, and let the runner resume the run. Both AWS plans have one forward step, so there are two windows and both are proved:

- E01, before the forward step lands: the step's first call is parked, the hub restarted with the switch set; expected `rolled_back`, `error_class` `kill_switch`, no step recorded, no write forwarded, the key unchanged.
- E03, during rollback: verify fails, the undo's write is parked while the key is still on, the hub restarted with the switch set; expected the rollback to finish (`rolled_back`) and the key to end off. This shows the write credential still resolves for a started run's undo while the switch is set, and that nothing new starts (E02).

## What each check proves

| Check | Proves |
|---|---|
| A01 to A03 | The set-up path is the product's own: credentials stored through the API, source on the proxy, inventory refreshed, tenant switch needing a second approver (`actions.enable`), write credential attached, source enabled, default key chosen |
| B01 to B04 | `enable_rotation`: dry run (reads only), proposal by alice, approval by bob with the plan hash, run `done`, verify ok, key rotating; then the undo as a new proposal approved by bob, rotation off again |
| C01 to C03 | `default_encryption.set` the same way: bucket default AES256 to `aws:kms` on the chosen key and back |
| D01 | A verify failure on `enable_rotation` triggers the undo without anyone asking: `rolled_back`, `error_class` `verify_failed`, writes on the key exactly Enable then Disable, key off |
| D02 | The same on `default_encryption.set`, with a second client putting the old default back after the hub's write. The undo then finds the prior state already in place and succeeds without writing (said here so it is not read as a second rollback write). |
| E01 to E03 | The kill switch, as above |
| F01 to F05 | Refused: self-approval, the `mcp-agent` role, a stale hash (the hash of an earlier dry run) and a missing one, an edited stored plan (edited in the hub's database, hash left alone). After each refusal the proposal is still pending, no run exists, no write was forwarded and the emulator is unchanged |
| G01 to G05 | Leak check. The write credential carries a random marker in `client_secret`, a field the AWS path never reads, next to the emulator's real keys. The marker (plain, base64, hex) and the emulator's real secret access key are searched for in: every file under the data directory as raw bytes (database, `-wal`, key and CA files), every page of the audit rows, every API answer of the run (run detail views carry the plan; pending actions; settings; credential list), the hub log, and the traffic the proxy forwarded. G05 is the positive control: the write credential row exists, writes were made under it, and the same scanners find a known run id and an action audit row, so zero hits is not vacuous |
| H01, H02 | Named SKIPs. `crypto.key.rotate_now` ships no executor in 1.8 (no undo, D-383). The OpenBao item is out of 1.8: no Vault action type ships |

## Likely first-run friction (check these first)

Every failure line prints the run's `error_class` and `verify.mismatches`.

- Rotation verify requires a next rotation date and the planned period. If the emulator omits them, B03 fails with mismatches `next_rotation_date` or `rotation_period`; that is an emulator gap to record, not a product bug.
- `EnableKeyRotation` with `RotationPeriodInDays` may be unsupported by the emulator.
- The default-encryption plan reads the key policy and grants; an emulator that does not answer them yields the documented "cannot confirm writers can use the key" warning, not a refusal.
- The emulator's key ARN must carry a 12-digit account (the executors refuse anything else).
- Emulator S3 returns a rule for a bucket only after the harness `PutBucketEncryption` (the plan refuses a bucket with no rule).

## What is NOT proven

- IAM: the emulator does not enforce policies. That the least-privilege write policy (`PublishedWritePolicy`) is enough, that a too-wide credential is refused, and that a revoked or throttled credential behaves, are not tested here (recorded fixtures cover the executor side).
- Key policies and grants: a key whose policy denies the writer, S3 writers without `kms:GenerateDataKey`, and cross-account keys.
- Quotas, throttling and real eventual consistency (the verify window is exercised only against the emulator's immediate consistency, plus the 30 second retry under an injected disagreement).
- Real accounts, multiple regions, multi-Region keys, imported or custom-store keys, HSM tiers.
- The kill switch is proved by restart, because that is the only way the product allows it to change. A hub that gets the variable without a restart cannot happen.
- `crypto.key.rotate_now`, Azure and Google executors (Preview, recorded-response proof only), the OpenBao transit proof.
- The leak check scans what the harness can reach. Encrypted-at-rest means the credential store holds no plaintext marker by construction; the scan proves it holds none in the clear, not that the encryption is sound.
- Emulator resources (keys, buckets) are not deleted; the emulator is stopped at the end of `run.sh`.

Results are recorded in a `docs/release/LIVE_RESULTS_*` page after a real run, as for the other harnesses.
