# Live results: Bluetooth bond posture (W43-07), v1.5

- Date: 2026-12-02
- Commit: e56b990e (branch feat/v1.5-bluetooth-access)
- Status: **fixture only.** No run has read the bonds of a real adapter. The live run is blocked until one BR/EDR device and one LE device are paired to a Linux machine with BlueZ (W43-07). Until it is recorded here, the Bluetooth page keeps both the Preview and Experimental badges.
- Environment: the Go test suite on an Apple M4 (darwin/arm64, Go 1.27.4), and, for the agent package, the same suite cross-compiled for linux/arm64 and run in a plain Alpine container with no Bluetooth stack. Neither environment has a radio, a BlueZ daemon or a management socket.

## Verdict

**PASS against fixtures; nothing was read from a real adapter, a real bond file or a real management socket.**

## What ran

| Package | Command | Result |
|---|---|---|
| `internal/btposture` | `go test -count=1 -v ./internal/btposture/` (darwin and linux/arm64) | 34 tests pass on both; 60 with subtests on darwin |
| `cmd/kryptkeeper-agent` | `go test -count=1 -v ./cmd/kryptkeeper-agent/` | darwin: Bluetooth tests pass, the end-to-end leak test **skips** (it reads nothing off Linux). linux/arm64 container: 43 tests pass, the leak test included |
| `internal/cryptoinventory` | `go test -count=1 ./internal/cryptoinventory/` | pass (includes the Bluetooth finding table and policy tests) |
| `internal/cryptoinventory/host` | `go test -count=1 ./internal/cryptoinventory/host/` | 3 tests pass |
| `internal/bootstrap` | `go test -count=1 -run Bluetooth ./internal/bootstrap/` | 4 tests pass |

## What the fixture suite proves

Fixtures are one `info` file per classic key type 0 to 8, a PIN pairing, one per LE key type 0 to 4, a `true` and `false` Authenticated value, Peripheral and Slave sections, signature keys and a bond with no keys, in `internal/btposture/testdata/info`.

- **Parsing** (`internal/btposture/bond_test.go`): `TestParseInfoClassicKeyTypes`, `TestParseInfoLEAuthenticated`, `TestParseInfoOutOfRangeIsNilAndPartial`, `TestParseInfoPeripheralWinsOverSlave`, `TestParseInfoDiscardsEverythingElse`, `TestParseInfoOversizedLine`, `TestMajorClass`, `TestReadBonds`, `TestReadBondsClampsFutureTimes`, `TestReadBondsOpensOnlyInfo`, `TestReadBondsPartialOnUnreadableInfo`, `TestReadBondsRootMissing`, `TestReportNeverContainsSecrets`.
- **Adapter settings** (`adapter_test.go`): `TestDecodeControllerInfo`, `TestDecodeIndexList`, `TestMgmtReply`, `TestReadDebugfs`, `TestReadDebugfsNeverOpensKeyFiles`, `TestReadDebugfsRejectsJunk`, `TestReadMainConf`, `TestMergeDebugfsSCOnly`.
- **Device reference** (`devref_test.go`): `TestDeviceRefGolden`, `TestDeviceRefDependsOnSaltAndOrder`, `TestDeviceRefRejectsBadInput`, `TestLoadOrCreateSalt`, `TestLoadOrCreateSaltRefusals`.
- **Collection** (`collect_test.go`): `TestCollectOK`, `TestCollectNoAdapter`, `TestCollectPartial`, `TestCollectSkipsBondsOfAbsentAdapter`, `TestCollectFailsOnCancelAndEmptySalt`, `TestCollectCapsBonds`.
- **Fuzz** (`fuzz_test.go`): `FuzzBondRecord`, `FuzzMgmtResponse`. The normal run executes only their seeds; the nightly job fuzzes.
- **Agent** (`cmd/kryptkeeper-agent/bluetooth_test.go`): `TestBluetoothPostureEnvParsing`, `TestBluetoothBondsRefusesExtraArguments`, `TestBluetoothSudoersIsOneExactRule`, `TestRunBluetoothBondsRequest`, `TestBTCollectorDisabledAndPlatform`, `TestBTCollectorNotPermittedAndFailed`, and `TestBluetoothEndToEndLeaksNothing`: the whole path against the fixture tree, failing if any key value, full address or the salt appears in the root half's output, the agent's logs or the upload body (the salt must appear only on the root half's standard input).
- **Findings** (`internal/cryptoinventory/radiofindings_test.go`): `TestBluetoothFindingTable` (every classic and LE key type, PIN, short LE key, adapter debug keys, minimum key size, Secure Connections and stale-bond cases), `TestBluetoothFindingSeveritiesAndToday`, `TestRetiredBluetoothAssetRaisesNothing`, `TestBluetoothPolicyRoundTrip`, `TestAccountPolicyRoundTrip`.
- **Hub ingest** (`internal/cryptoinventory/host/ingest_test.go`, `internal/bootstrap/agent_bluetooth_test.go`): `TestIngestLifecycle`, `TestIngestedFindings`, `TestAgentInventoryRefusedBluetoothBlockIsIgnoredButThePushIsAccepted`, `TestAgentInventoryBluetoothDefaultTenantAndStatuses`, `TestAgentTenantFollowsTheRedeemedEnrollmentToken`, `TestBluetoothBondsAppearInTheCBOM`.

## Not proven

- Reading a real `/var/lib/bluetooth` tree, a real management-socket reply from a real controller, or a mounted debugfs. The management-socket decoder runs on recorded bytes only; the socket itself was never opened on a machine with an adapter.
- That the BlueZ version on a given distribution writes the sections and keys the fixtures assume (the fixtures follow BlueZ 5.85 as read from its source and documentation).
- That a removed bond is retired on the next run on a real machine (proven in the ingest tests against a stored fixture).
- That sudo, `NoNewPrivileges=false` and `ProtectSystem=strict` combine as documented on a real systemd host: the sudoers text is tested, the unit is not run.
- Any host other than Linux, and the agentless path (not built).

## What unblocks the live run

One Linux machine with a Bluetooth adapter and BlueZ, the agent installed with the opt-in and sudoers rule from [BLUETOOTH_POSTURE.md](../ops/BLUETOOTH_POSTURE.md), one BR/EDR device and one LE device paired to it, and a hub. Pass criteria: the agent reports both bonds with the right key types; no key value, name or full address reaches the hub (checked in the hub database, the audit log and the agent log); removing a bond retires it on the next run.
