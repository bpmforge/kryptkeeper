# Bluetooth pairing strength on managed Linux hosts (preview, experimental)

Kryptkeeper 1.5 can report, for each managed Linux host that opts in, which Bluetooth devices are bonded to it, how each
bond was made, how strong its stored key is, and whether the adapter accepts weak or debug pairing. It reads the host's
own bond records. It does not scan for nearby devices, probe or pair with anything.

This is marked **Preview** and **Experimental** in the console. It is proven on fixtures only: the test suite runs the
parser, the finding rules and the leak checks against recorded BlueZ files, but no run has yet read the bonds of a
real adapter with a real BR/EDR and a real LE device paired. Treat a finding as a lead to check on the host, and treat
a clean page as "nothing found in what was read", not as proof. The record is
[LIVE_RESULTS_BLUETOOTH_v1.5.md](../release/LIVE_RESULTS_BLUETOOTH_v1.5.md).

Decisions: D-336 (a Linux-first preview), D-352 (agent only, opt-in, one sudoers command), D-353 (what is read and what
the hub receives), D-354 (findings), D-359 (the device reference).

## What you get

- A **Bluetooth** page (Crypto estate group, with Preview and Experimental badges): hosts that report an adapter, their
  adapter settings, and bonds counted by pairing class (debug key, legacy, unauthenticated, authenticated P-256) with
  their findings.
- Bonds and adapters as crypto assets of kind `radio_link`, so `GET /api/v1/crypto/assets?kind=radio_link`, the asset
  pages, finding exceptions, the CBOM and the post-quantum counts work the same as for keys and certificates.
- A host that has not opted in is listed with the steps to do it. It is never shown as "no bonds".

## Limits

- **Linux with BlueZ only.** Windows and macOS keep less about each bond and are not read (ROADMAP, Later).
- **Agent only.** Agentless reading over SSH would need a new verb in the privilege helper, which changes its pinned
  hash for every install (ROADMAP, Later).
- **Classic key size is not measured.** A classic (BR/EDR) bond stores no key size. Measuring it needs a live link and a
  raw controller command, which 1.5 does not do. Only LE bonds carry a key size.
- **Dates are approximate.** BlueZ stores no pairing date. "First bonded" is the device directory's modification time and
  "last changed" is the `info` file's, so a restored backup or a file copy moves them. Every stale-bond message says
  "approximate".
- **Secure-Connections-only mode** is confirmed only when debugfs is mounted. Otherwise it is read from the
  `SecureConnections` line of `main.conf` and shown as "configured, not confirmed".
- **Not lab-proven.** See above: fixtures only until a run on a real machine is recorded.

## What is read, and what is never read

Only the host's own bond records. The root half of the agent reads:

| Source | Kept | Never read or never kept |
|---|---|---|
| `/var/lib/bluetooth/<adapter>/<device>/info` | `SupportedTechnologies`, `AddressType`, the major class from `Class`; the classic link key `Type` and `PINLength`; the LE long-term key's type and `EncSize` (from `[LongTermKey]`, `[PeripheralLongTermKey]` or `[SlaveLongTermKey]`); whether an identity resolving key or a signature key exists | Every `Key=` line, `IRK`, `CSRK`, `Rand`, `EDiv`, `Name`, `Alias`, service lists, the full device address |
| File times of the device directory and its `info` | Two timestamps (approximate, see Limits) | |
| The kernel's Bluetooth management socket, read commands only | Controller version, and the settings `secure-conn`, `ssp`, `le`, `bredr`, `debug-keys` | Anything that writes a setting. The agent never runs `btmgmt` |
| debugfs `/sys/kernel/debug/bluetooth/hciN/`, if mounted | `sc_only_mode`, `min_encrypt_key_size`, `use_debug_keys`, `min_key_size`, `max_key_size` | `link_keys`, `long_term_keys`, `identity_resolving_keys`, and every file not on that list: the agent never opens them |
| `/etc/bluetooth/main.conf` | The `SecureConnections` value | |

The parser is an allowlist of section and key pairs. A line that is not on the list is dropped as it is read, and the
report type has no field that could hold a key, a name or a full address, so one cannot be sent by mistake. A test runs
the whole path against a fixture tree that holds known key values and fails if any of them appears in the root half's
output, the agent's logs or the upload; the ingest tests check the audit record carries counts only. The bond parser and the management-socket decoder also have
fuzz targets.

The root half writes nothing, opens no network connection and takes no argument besides its own name. The hub cannot turn
collection on: the opt-in lives in the agent's own settings on the host.

## Devices are identified by a salted reference

Bond files name people's devices, so the hub never receives a device's full address or name.

- **Device reference** (D-353, D-359): the first 16 bytes of `HMAC-SHA256(salt, adapter address || device address)`,
  written as 32 lowercase hex characters. The salt is 32 random bytes that the unprivileged agent creates on first use and
  keeps in `/var/lib/kryptkeeper-agent/bluetooth-salt` (mode 0600). It hands the salt to the root half on standard input
  for each run. A device address has only 48 bits, so an unsalted hash could be reversed; with the salt it cannot, and the
  same device on two hosts gets two unrelated references. The reference is stable on one host for as long as the salt
  file exists. Deleting the salt retires every bond and recreates it under a new reference.
- **What the hub does receive** about a bond: the technologies (BR/EDR, LE or both), the address type (public or random
  static), the vendor prefix (first three octets) of a public address only, the major device class (computer, phone,
  audio, peripheral, imaging, wearable, health or other), the key types and the LE key size, whether an identity or
  signature key exists, and the two approximate times.
- **What it does not receive:** a key value, a device name or alias, a service list, a full address. An adapter is
  identified by its host and index (`hci0`), not its address.

## Opt a host in

All of these steps run on the managed host. The Linux agent must already be installed and enrolled (Agents page in the console).

1. Set the opt-in in the agent's environment file. Anything other than `true` is off:

   ```
   KRYPTKEEPER_BLUETOOTH_POSTURE=true
   ```

2. Install the sudoers rule. The agent prints it:

   ```bash
   kryptkeeper-agent --generate-bluetooth-sudoers | sudo tee /etc/sudoers.d/kryptkeeper-bluetooth
   sudo chmod 0440 /etc/sudoers.d/kryptkeeper-bluetooth
   sudo visudo -cf /etc/sudoers.d/kryptkeeper-bluetooth
   ```

   If the agent account is not called `kryptkeeper-agent`, add `--user=<name>`. The file contains exactly one rule (plus
   a commented `!requiretty` line for old RHEL and CentOS hosts):

   ```
   kryptkeeper-agent ALL=(root) NOPASSWD: /usr/local/bin/kryptkeeper-agent --bluetooth-bonds
   ```

   It has no wildcard, so sudo matches the written argument literally. It is a separate file from the Renewal Autopilot
   rule and from the trust-store rule, and never widens either.

3. Check the agent binary. `/usr/local/bin/kryptkeeper-agent` must be owned by root and **not writable by the agent
   account**; otherwise the rule is a root shell.
4. In the agent's systemd unit set `NoNewPrivileges=false`. The shipped unit sets it to `true`, which blocks sudo. The
   unit's `ProtectSystem=strict` still allows the root half to read `/var/lib/bluetooth`; the unit already lists
   `/var/lib/kryptkeeper-agent` as writable, which is where the salt lives. (`kryptkeeper-agent --generate-systemd`
   prints the unit with a comment on this.)
5. Restart the agent. The next inventory push carries the Bluetooth block, and the host appears on the Bluetooth page.

To turn it off, remove the line from the environment file and restart. The agent then reports `disabled` and stops
running sudo. Delete the sudoers file to remove the privilege itself. Bonds already stored stay until you retire the
source or the next successful run no longer sees them; a `disabled` report retires nothing.

## What the page shows

- **Hosts that are not collecting**: hosts whose status is `disabled` or `not_permitted`, with the steps above.
- **Adapters**: version, Secure Connections supported and enabled, Secure-Connections-only (confirmed or configured),
  debug keys accepted, minimum encryption key size.
- **Bonds**: grouped by pairing class, showing the technologies, class, key types, LE key size and approximate dates.
- **Findings** on each asset, with the usual Accept risk flow.

### Collection status

The page shows one status per host. The agent sets it; the hub adds `invalid`.

| Status | Meaning | What to do |
|---|---|---|
| `ok` | Everything on the allowlist that exists was read. Bonds no longer present are retired. | Nothing. |
| `partial` | Some adapter or bond file could not be read. Bonds seen are stored; **nothing is retired**. | Check the agent's log line `bluetooth posture: status=partial`; look at the permissions under `/var/lib/bluetooth`. |
| `disabled` | The host has not opted in. | Follow the steps above if you want it. |
| `not_permitted` | Sudo refused the root half: the sudoers line is missing, or `NoNewPrivileges=true` blocks sudo. | Steps 2 and 4. |
| `no_adapter` | BlueZ's state directory is absent or no adapter is present. | Expected on a server with no radio. |
| `unsupported` | Not Linux. | None; the block is not sent by Windows and macOS agents. |
| `failed` | The root half ran but returned nothing usable (or the salt could not be created). | Check the agent log and that `/var/lib/kryptkeeper-agent` is writable by the agent account. |
| `invalid` | The hub refused the block because a field failed validation. The rest of the push was accepted. | Update the agent and hub to the same version; open an issue if it persists. |

`disabled`, `not_permitted` and `unsupported` report nothing to ingest. A collection that is `ok` retires a bond the next
run no longer sees (for example after you remove it with `bluetoothctl remove`); every other status retires nothing, so a
glitch never makes a weak bond look fixed.

## Findings

Findings are on `crypto_asset`, so the 1.3 exception flow applies unchanged. Key types are the HCI link key type for classic
bonds (0 combination, 1 local unit, 2 remote unit, 3 debug combination, 4 unauthenticated P-192, 5 authenticated P-192,
6 changed combination, 7 unauthenticated P-256, 8 authenticated P-256) and the management long-term-key type for LE
bonds (0 unauthenticated legacy, 1 authenticated legacy, 2 unauthenticated P-256, 3 authenticated P-256, 4 debug P-256).
A `true` or `false` in an old or hand-edited file reads as 0. Only critical and high findings reach the Today page.

| Code | Severity | Raised when |
|---|---|---|
| `bt.debug_key` | critical | A classic bond of type 3 or an LE bond of type 4. The debug private key is published in the Bluetooth specification, so anyone who recorded the link can decrypt it. |
| `bt.debug_keys_enabled` | high | The adapter accepts or is set to use debug keys. |
| `bt.legacy_pairing` | high | Classic type 0, 1, 2 or 6, a PIN pairing (`PINLength` above 0), or LE type 0 or 1. Legacy pairing can be broken from a recorded pairing. |
| `bt.short_le_key` | high | An LE key shorter than the policy minimum (16 bytes by default). |
| `bt.unauthenticated_pairing` | medium | Classic type 4 or 7, or LE type 2 ("Just Works": no protection against an active attacker). |
| `bt.p192_pairing` | medium | Classic type 4 or 5. P-192 key agreement is about 80 bits, below every policy floor. |
| `bt.adapter_min_key_size_low` | medium | debugfs `min_encrypt_key_size` is below the policy minimum. The kernel default is 7, the floor the KNOB attack abused. |
| `bt.adapter_no_secure_connections` | medium | The controller does not support Secure Connections. |
| `bt.sc_only_off` | low | Policy asks for Secure-Connections-only mode and it is not on (or not known to be on). Off in policy by default: the mode defends against downgrade attacks but breaks older devices. |
| `bt.stale_bond` | low | The bond's files have not changed for longer than the policy age (365 days by default). Approximate. |
| `bt.quantum_vulnerable` | info | Every bond: pairing rests on P-192 or P-256 key agreement, which a quantum computer could break. Counts toward the migration total; never reaches Today. |

An unknown fact never raises a finding: an adapter whose debugfs is not mounted raises nothing about the minimum key size.

### The policy

Three tenant crypto-policy fields tune these rules: `bt_min_le_key_bytes` (default 16), `bt_require_sc_only` (default
false) and `bt_stale_bond_days` (default 365, 0 turns the check off). Read the policy, change the fields and put it back:

```bash
curl -sS "$HUB/api/v1/crypto/policy" -H "Authorization: Bearer $ADMIN_TOKEN" > policy.json
# edit bt_min_le_key_bytes, bt_require_sc_only or bt_stale_bond_days in policy.json, then:
curl -sS -X PUT "$HUB/api/v1/crypto/policy" -H "Authorization: Bearer $ADMIN_TOKEN" \
  -H 'Content-Type: application/json' -d @policy.json
```

Each asset's `algorithm` and `strength_bits` come from the same strength policy as every other crypto asset (P-256 key
agreement 128 bits, P-192 80, legacy pairing 0). The policy page in the console does not edit these fields yet.

## API, reports and MCP

- `GET /api/v1/crypto/assets?kind=radio_link` lists adapters and bonds; `GET /api/v1/crypto/summary` carries Bluetooth
  counts. Both need the same permission as the rest of the crypto estate.
- The CBOM lists bonds as related crypto material with the key-agreement algorithm, never a key value.
- MCP: the existing `list_crypto_assets` and `get_crypto_asset` tools cover Bluetooth. There is no new tool and no write.
- Agent hosts also show their collection status on the host report (`bluetooth_status`).

## Related

- [CRYPTO_POSTURE.md](CRYPTO_POSTURE.md): the strength policy and the other crypto estate pages.
- [TRUST_STORE_PUSH.md](TRUST_STORE_PUSH.md): the same consent-plus-one-sudoers-line pattern.
- [LIVE_RESULTS_BLUETOOTH_v1.5.md](../release/LIVE_RESULTS_BLUETOOTH_v1.5.md): what the fixture suite proves.
- [ROADMAP.md](../ROADMAP.md): Bluetooth on Windows and macOS, agentless reading, classic key size, nearby devices.
