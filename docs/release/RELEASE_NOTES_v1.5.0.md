# Kryptkeeper 1.5.0

Kryptkeeper 1.5 adds two previews:

- **The automation accounts report** shows which accounts Kryptkeeper itself uses to reach your hosts and services,
  and how much each one can do. It also writes a privilege reduction plan with the smallest access that still renews
  every certificate. The report and the plan are read-only: Kryptkeeper never changes an account, never rotates a
  secret and never runs the plan.
- **Bluetooth pairing strength** is reported for managed Linux hosts that opt in through the agent. Kryptkeeper reads
  the host's own bond records. It never reads a key value, a device name or a full device address.

Operator guides: [docs/ops/AUTOMATION_ACCOUNTS.md](../ops/AUTOMATION_ACCOUNTS.md) and
[docs/ops/BLUETOOTH_POSTURE.md](../ops/BLUETOOTH_POSTURE.md). Proof records:
[LIVE_RESULTS_ACCOUNT_ACCESS_v1.5.md](LIVE_RESULTS_ACCOUNT_ACCESS_v1.5.md) (a container lab, every step passed) and
[LIVE_RESULTS_BLUETOOTH_v1.5.md](LIVE_RESULTS_BLUETOOTH_v1.5.md) (fixtures only; no real adapter yet).

## Added

- **The automation accounts report (preview)** has a page in the console. It lists every account Kryptkeeper uses,
  whether the secret is stored in Kryptkeeper or fetched from Vault, OpenBao or a PAM.
  - **Facts for each account:**
    - its privilege on each host, as observed by the last scan (`root`, `sudo_all`, `sudo_broad`, `helper`, `none`);
    - the certificates and keys it reaches;
    - how old its secret is;
    - when it was last used.
  - **Findings:** a standing super-user, a secret never rotated, a secret older than the policy age, an unused
    account, an orphaned account, a long-lived cloud access key, broader access than the plan needs, and an expired
    bootstrap account nobody confirmed was disabled. Findings use the usual exceptions, the Today page and trends.
  - **The privilege plan:**
    - Each host gets the current and proposed class, the exact commands to run, and what access would be removed.
    - Linux targets get no sudo at all, or sudo for the pinned helper only. File ACLs use the service's observed uid,
      and the plan never runs `chown`.
    - Kubernetes gets a namespaced Role on the named Secrets, and cloud sources get their read-only policy.
    - Windows gets guidance, marked not lab-proven.
    - Plans are immutable snapshots with a SHA-256 and can be exported as JSON, CSV or Markdown. The latest plan is
      included in the evidence pack, the access review and the executive report.
  - **Bootstrap credentials:** you can mark a broad account used for the first scan to expire in 1 to 30 days.
    - At expiry the hub overwrites its stored secret and blocks every target that still uses the account with
      `CREDENTIAL_EXPIRED`.
    - Until an administrator confirms the account was disabled or rotated at its source, a finding stays open.
  - **MCP read tools:** `list_automation_accounts` and `get_privilege_plan`.
- **Bluetooth pairing strength (preview, experimental, Linux agent only).**
  - A host opts in with `KRYPTKEEPER_BLUETOOTH_POSTURE=true` and one exact sudoers line. A small root half reads the
    BlueZ bond files, read-only management settings and debugfs when it is mounted.
  - A device is identified only by a salted HMAC reference computed on the host (D-359).
  - A Bluetooth page shows adapters and bonds grouped by pairing class.
  - **Findings:** debug keys, legacy or PIN pairing, short LE keys, unauthenticated ("Just Works") pairing,
    P-192 pairing, a low adapter minimum key size, no Secure Connections, Secure-Connections-only off when policy
    asks for it, and stale bonds.
  - Bonds and adapters are crypto assets of kind `radio_link`, so they appear in the CBOM and the post-quantum
    counts.

## Changed

- The credentials API reports secret age, last use and bootstrap state. A new permission, `credential.list`, lets a
  role read the account report without managing credentials. Generating a plan requires `discovery.manage`.
- Each scan records the privilege class it observed on the target (Linux; WinRM is not recorded yet).
- The tenant crypto policy gains `account_secret_max_age_days` (365), `account_unused_days` (90),
  `bt_min_le_key_bytes` (16), `bt_require_sc_only` (false) and `bt_stale_bond_days` (365).

## Not in this release

These items are on the [roadmap](../ROADMAP.md):
- Bluetooth proven on a real host with a classic and an LE device paired (W43-07).
- The account report run on lab virtual machines.
- The Windows privilege class.
- Bluetooth without the agent, and on Windows and macOS.
- Telling a cloud role from a long-lived key.
- Every tenant's plan in the scheduled evidence pack.
- Applying the plan. That is a 2.0 item behind the approval queue.

## Upgrade notes

- Four migrations, 000397 to 000400, on SQLite and Postgres, each with a rollback.
- Secret age is approximate for credentials that existed before 1.5. It starts from their last update time until the
  secret next changes.
- Bluetooth stays off until a host opts in. To turn it on, also set `NoNewPrivileges=false` in the agent's systemd
  unit so that sudo can run the root half. See the operator guide.
