# Security review for Kryptkeeper 2.0 (W47-17)

Scope: what 1.8, 1.9 and 2.0 added since v1.7.2. That is `internal/cryptoact` (core, aws, azure, gcp),
`internal/credversions`, `internal/credrotate`, `internal/stepdown`, the action handlers in
`internal/bootstrap` (`action_*.go`, `stepdown_report*.go`, `handlers_ssh_key_inventory.go`,
`channel_removed.go`, the 410 handler of `/inventory/keys`), `cmd/kryptkeeper/acting_*.go`, migrations
000407 to 000410, and the pages `Actions*.tsx` and `CloudKeys.tsx`.

Date: 2026-12-09. Method: manual reading of every route and every place that builds a remote command
or a provider URL, plus the tool runs listed under "Tools".

## Result

0 critical, 0 high, 1 medium (a dependency, fixed), 5 low (3 fixed, 2 on the roadmap), 7 informational
areas reviewed and recorded as not an issue. 4 fixed in total (3 code, 1 lock file), 2 roadmap.

## Findings

| Id | Severity | File:line | Status | Evidence |
|---|---|---|---|---|
| SR2-01 | Low | `internal/bootstrap/action_runs_api.go:419` | fixed | The undo route checked for an open undo proposal and then created one, with no lock between the two steps. Racing requests filed duplicates (the proposal route holds `actionProposeMu` for the same reason). Duplicates could not both run, because approval re-checks the gate and the active-run rule, but they cluttered the queue and the approver view. The check and the create now run under `actionProposeMu`. Test: `TestRunsAPIConcurrentUndoFilesOneProposal` (12 racing requests: exactly one 201). |
| SR2-02 | Low | `internal/stepdown/lines.go:139` | fixed | `sensitivePath` refused `/etc/shadow` and the other authentication files, but not their backup copies (`/etc/shadow-`, `/etc/gshadow-`, `/etc/passwd-`, `/etc/group~`). A step-down plan line granting the narrow account read access to one was accepted. The plan lines are computed by the hub from what discovery finds in service configuration, which a local service owner can influence. The deny rule now also matches the `-` and `~` suffix. Test: `TestSensitivePathCoversBackupCopies`. |
| SR2-03 | Low | `internal/bootstrap/audit_events.go:43` | fixed | Several new routes (`/actions/suggestions`, `/actions/sources/{id}`, `/actions/runs/{id}`, `test-write-access`) audit the id the request named before they know it exists. A control character or line separator in it was stored in the audit row and printed by the "audit append failed" log line, and an id of any length was stored. The proposal routes already had `auditSafeRef` for this; the others did not. Fixed once in the audit writer: an id with a control character or line separator is recorded as `invalid`, and an id over 512 bytes is cut. SIEM forwarding already escaped these characters. Test: `TestAuditResourceIDIsLogSafe`. |
| SR2-04 | Low | `cmd/kryptkeeper/acting_credrotate.go:303` | roadmap | The rotation scheduler files proposals through its own queue adapter, outside `actionProposeMu`. A scheduled and a manual proposal for one credential can both be open. Neither can run twice (the approve-time gate and the active-run rule refuse the second). Roadmap row SR2-04. |
| SR2-05 | Low | `internal/db/migrations/*/000407_action_runs.up.sql:34` | roadmap | The one-active-run unique index includes the resource kind, so a rotation and a retire of one credential are not exclusive at the database. The in-process lock and the gate's overlap check cover one hub. Two hubs on one PostgreSQL database are the gap. Roadmap row SR2-05. |
| SR2-06 | Medium | `ui/package-lock.json` (`react-router` 7.18.4) | fixed | `npm audit --omit=dev` reported two high advisories in `react-router` 7.0.0 to 7.18.4 (server-render denial of service, prototype pollution in a vendored deserializer). The console is a browser-only app and uses neither path, so it was not reachable, but the audit gate would fail. The lock file now resolves 7.18.7 (and `set-cookie-parser` 2.7.3); `npm audit --omit=dev` reports 0. No change to `package.json`. Run `npm ci` and the UI tests on the release build. |
| SR2-07 | Info | `cmd/kryptkeeper/acting_clients.go:62` | not-an-issue | Egress to providers goes through `egress.NewClient`. `AllowPrivate` is on so a custom AWS endpoint (an S3-compatible store) works. Loopback and plain HTTP are allowed only when the source has a custom endpoint, and only AWS sources may have one (`source.go:177`), and only for hosts on the operator's allow list (`KRYPTKEEPER_CRYPTO_SOURCE_ENDPOINT_ALLOW`). Link-local and cloud-metadata addresses are refused at dial time, so DNS rebinding does not help. Azure and Google endpoints are fixed hosts. |
| SR2-08 | Info | `internal/cryptoact/azure/client.go:111`, `gcp/client.go:51` | not-an-issue | Provider URLs are built from inventory ids, which a tenant's own cloud account can name. Each id is checked against a strict pattern first (Azure key name `[0-9A-Za-z-]{1,127}` on a `*.vault.azure.*` host only, Google key and bucket patterns, AWS ARN, bucket and region patterns) and path parts are escaped. The bearer token is sent only to a vault host. A Google service-account `token_uri` is honoured only for Google hosts (`cryptoinventory/gcp/token.go:35`). |
| SR2-09 | Info | `internal/credrotate/dial.go:114`, `sshkey.go:30`, `stepdown/hostops.go` | not-an-issue | No remote shell line is built from data. Every remote command is a fixed program with value arguments; the one path that joins a line (`quoteJoin`, password login) single-quotes each word and escapes embedded quotes. The scripts for `authorized_keys` are constants that use `$HOME`. Passwords travel on standard input and are refused if they hold a line break or NUL. The step-down plan parser accepts only the exact lines the calculator renders, an account name `kk-[a-z0-9_-]{0,28}`, and refuses `chown`. Host keys are pinned for every login, and both dial paths use the egress guard (loopback and private allowed as for discovery; metadata refused). |
| SR2-10 | Info | `internal/bootstrap/action_queue.go:262`, `action_runs_api.go`, `action_settings_api.go` | not-an-issue | Authorisation and tenancy on the 13 new routes: see the route table below. Every acting approval is bound to the plan hash, expiry (24 hours) and freshness (1 hour); the executor repeats every check of the handler and refuses a context with no hash, so break-glass and replay cannot run an acting type. The generic proposal route refuses acting types. Caps (open proposals, runs per day, one per resource) are checked under a lock at propose and at approve. |
| SR2-11 | Info | `internal/bootstrap/action_write_credential.go`, logs | not-an-issue | Secret handling: `WriteCredential` redacts itself in every format and JSON path and is zeroed after use; the attach rule refuses the read credential and another tenant's credential, and the answer does not tell which. Logs name error types, not provider text; run, plan and audit records carry identifiers and field names only (plan validation refuses secret-shaped keys and PEM text). Versions of a credential are stored only as the existing sealed envelope; no column holds a plaintext secret (`000409`). |
| SR2-12 | Info | `ui/src/pages/Actions*.tsx`, `CloudKeys.tsx` | not-an-issue | No `dangerouslySetInnerHTML`, `innerHTML`, raw `href` from data or `window.open` in the new pages. Ids go into URLs through `encodeURIComponent` or `queryString`. |
| SR2-13 | Info | `internal/db/migrations/*/000407` to `000410` | not-an-issue | All four are additive (`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN` with a default), run in a transaction, and have a down pair. `000410` marks rules by an exact plugin id or the `id/` prefix and drops nothing. The SQLite and PostgreSQL pairs match. All SQL in the new stores is parameterised. |

## Routes added since v1.7.2

`git diff v1.7.2..HEAD -- docs/openapi.yaml` adds 13 paths and removes one. Every handler authenticates
first and answers 401 before any lookup; the global write gate also applies to every POST, PUT, PATCH
and DELETE.

| Route | Who may call | Tenancy |
|---|---|---|
| GET `/inventory/ssh-keys` | `key.manage`, `report.read` or admin | Host keys scoped to the caller's tenant; the hub-wide SSH user key list only for a caller that bypasses tenant filtering. |
| GET `/access/stepdown` | `report.read` and `credential.list`, or admin | Graph and states of the caller's tenant. |
| GET `/actions/runs`, GET `/actions/runs/{id}` | `key.manage`, `report.read` or admin | Store reads take the caller's tenant; another tenant's run answers 404. |
| POST `/actions/runs/{id}/undo` | Any role that may write, never `mcp-agent` or requester | Run loaded in the caller's tenant; files a proposal, executes nothing. Needs normal approval. |
| GET `/actions/suggestions` | Proposers, `key.manage`, `report.read`, admin | Asset read through the caller's scope. |
| POST `/actions/dry-run`, POST `/actions/proposals` | Any role that may write (the write gate's propose rule), including `mcp-agent`; never a viewer | Asset, source, credential and host resolved inside the caller's tenant; another tenant's resource reads as unknown. |
| POST `/actions/test-write-access` | `key.manage` or admin | Source looked up in the caller's tenant. |
| GET `/actions/settings`, GET `/actions/sources/{id}` | `key.manage`, `report.read` or admin | Caller's tenant. |
| PUT and PATCH `/actions/settings` | Admin only; turning acting on files a proposal that a second approver must approve | Caller's tenant. |
| PUT `/actions/sources/{id}` and PUT and DELETE `.../write-credential` | `key.manage` or admin | Source and credential checked against the caller's tenant. |
| GET `/inventory/keys` | Nobody needed | Answers 410 with no data, for any caller. |

Two behaviours are by design and are noted here so they are not mistaken for gaps. Dry-run of a credential
rotation makes a real login with the stored credential, so it needs the same role that may propose; the
global API rate limit applies. Host and credential types have a per-tenant cap of 10 open proposals and a
per-resource daily cap, but no tenant-wide daily run cap; the second approver and the tenant switch are
the controls there.

## Tools

- `govulncheck -mode=binary` on a build of `cmd/kryptkeeper`: 0 vulnerabilities reach the code; 3 in
  required modules that the code does not call. (Source mode could not run: the installed `govulncheck`
  was built with an older toolchain than the repository's.)
- `go.mod` and `go.sum`: no change since v1.7.2.
- `npm audit --omit=dev` in `ui`: 2 high findings before (SR2-06), 0 after.
- Opengrep 1.30.x with the in-house rule packs `owasp`, `secrets`, `framework` and `house` (no registry
  rules) over the 109 source files changed since v1.7.2: 5 hits, all false positives (the SHA-1 of the
  OCSP issuer key hash that RFC 6960 mandates, and four constant names such as `login_with_new_secret_id`
  that the secret rule matched). Two files had partial-parse notices from the engine on TypeScript syntax.
  Semgrep itself is not installed.

## OWASP Top 10 (2021) mapping

| Category | Result |
|---|---|
| A01 Broken access control | Reviewed every new route (table above). Tenancy holds on each. SR2-01 is the only access-adjacent finding. |
| A02 Cryptographic failures | Sealed envelopes for versions; write credential redacted and zeroed; Ed25519 keys generated in the hub; host keys pinned. No finding. |
| A03 Injection | No shell line built from data (SR2-09); parameterised SQL; provider URLs built from checked ids (SR2-08). SR2-03 is log injection in audit rows. |
| A04 Insecure design | Hash-bound approval, two-person rule, caps, kill switch, fail-closed gates. SR2-04 and SR2-05 are the residual races. |
| A05 Security misconfiguration | Acting is off by default at tenant and source; kill switch parses fail-closed. No finding. |
| A06 Vulnerable components | SR2-06. |
| A07 Authentication failures | Every route authenticates before it looks anything up. No finding. |
| A08 Integrity failures | Plan hash checked at approve, at run creation and at start; the stored plan is hashed again each time. No finding. |
| A09 Logging and monitoring | Every refusal and success is audited with identifiers only; SR2-03. |
| A10 SSRF | SR2-07. |
