# Scheduled code scans from the hub (preview)

Kryptkeeper 1.7 can scan the default branch of your repositories on a schedule, from the hub, without a step in each
repository's pipeline. You connect a Git provider with a read-only token, name the owners (organisations, groups or
users) to scan, and the hub fetches one commit of each repository, scans it and stores the same `code.*` findings that
the pipeline scanner uploads.

**When to use it.** If a team can add a pipeline step, prefer the scanner in [CODE_SCANNING.md](CODE_SCANNING.md): your
code then never leaves your runner. Scheduled scans are for repositories that have no pipeline step, and for
organisations that want coverage before every team has adopted one. Both paths can run on the same repository.

This feature is **preview**. It has not yet been run against a real provider (see "Not proven here" below). It is off
until an operator turns it on, and it is read-only: Kryptkeeper never writes to a repository, posts a comment, opens a
pull request or uploads anything to a provider.

## 1. Turn it on

| Setting | Environment variable | Default | Notes |
|---|---|---|---|
| `code_scan.scheduled.enabled` | `KRYPTKEEPER_CODE_SCAN_SCHEDULED_ENABLED` | off | `true` starts the scheduler and workers. **A restart is required** for a change to take effect. |
| `code_scan.scheduled.concurrency` | `KRYPTKEEPER_CODE_SCAN_SCHEDULED_CONCURRENCY` | 1 | How many scans run at once, 1 to 4. Restart required. Each scan can use up to 1 GiB of memory and 2 CPUs, so size the host for the number you set. |

A value stored in the hub's configuration (Settings, or `PUT /api/v1/system/config`) wins over the environment variable.
An unreadable value counts as off, so the feature never starts by accident.

With the setting off, the connection routes answer `not_supported`, the console's **Connections** tab explains the
setting, and an upgraded hub fetches nothing.

## 2. Connect a provider

In the console, **Code** in the Crypto estate group has a **Connections** tab (Preview badge). The same operations are in
the API: `GET/POST /api/v1/code/connections`, `GET/PATCH/DELETE /api/v1/code/connections/{id}`,
`POST /api/v1/code/connections/{id}/test`, `POST /api/v1/code/connections/{id}/scan` and `GET /api/v1/code/jobs`. Writing
needs `key.manage`; reading needs `key.manage` or `report.read`. A `code-scanner` upload key opens none of them.

A connection holds:

- the provider (`github`, `gitlab` or `forge`) and, for GitHub Enterprise Server, GitLab self-managed and the self-hosted forge, the base
  URL;
- the token. It is accepted once, sealed into the outbound credential store and never returned or logged; the connection
  keeps only the credential's id. You may instead name an existing `api_token` credential of your tenant;
- `owners`: the organisations, groups or users to list. A connection never scans everything a token can see without a
  named owner;
- `include` and `exclude` name patterns, whether archived repositories and forks are included (both off by default), and a
  cap on repositories (default 500, `ListingCapped` below);
- `schedule` (`off`, `daily` or `weekly`; daily by default), `schedule_hour` and `max_archive_mb` (default 500).

**Test connection** lists the owners, reports how many repositories match, and says whether the token can write. The
answer is honest about what the provider tells us:

- When the provider reports the token's scope (classic GitHub tokens through `X-OAuth-Scopes`, GitLab through its token
  endpoint), `write_known` is true. A token that can write is accepted with the warning
  `code.connection_token_can_write`, and `token_can_write` is true.
- When the provider cannot report it (the self-hosted forge; fine-grained GitHub tokens; GitLab group and project tokens), `write_known`
  is false and `token_can_write` is false. The result carries the softer note `code.connection_token_scope_unverified`:
  the provider does not report this token's scope, so use a read-only token. The hub does not read the account's role
  as a stand-in, because that over-warned on read-only tokens.

### Token scopes

Give the token the least that lists repositories and downloads a commit. Nothing in 1.7 needs a write scope.

| Provider | Token | Scopes to grant | Status of the record |
|---|---|---|---|
| GitHub | Fine-grained personal access token | Repository permissions Contents: read and Metadata: read, on the repositories to scan | Confirmed against GitHub's documentation. Not yet run against github.com. |
| GitHub | GitHub App installation token you mint yourself | The same two permissions | **Unconfirmed**: not run. Kryptkeeper does not mint or refresh the token; when it expires the next job fails with `access_denied`. |
| GitLab | Group or project access token | `read_api` and `read_repository` | Scopes confirmed in GitLab's documentation; **not run** against GitLab. |
| the self-hosted forge | Access token | `read:repository`, and `read:organization` to list organisations | Scopes confirmed in the the self-hosted forge documentation; **not run** against a live server in 1.7 until the lab record exists. |

Notes the provider documentation leaves open, so Kryptkeeper handles them defensively rather than assuming:

- A fine-grained GitHub token and an installation token expose no scope header, and no endpoint reports their grant. The
  hub then falls back to the account's role on the repository, which can over-warn "token can write" but cannot hide a
  write token. The console says when the answer is an upper bound.
- GitLab group and project access tokens may not be able to read their own scopes. The hub falls back to the role of the
  token on the project (Developer or above counts as able to write).
- the self-hosted forge has no endpoint that reports a token's scopes at all, so the same role fallback applies.

The record of what was checked, and what is still unconfirmed, is `docs/board/specs/W45-01-PROVIDER-APIS.md`.

## 3. What is fetched, and what never is

For each repository the hub:

1. asks the provider for the default branch and its head commit;
2. if the head commit, the scanner version and the rule set version equal the last successful scheduled scan, records the
   job as `unchanged` and stops;
3. otherwise downloads **one archive of that commit** (a gzip-compressed tar) over HTTPS and scans it.

Every request is a `GET`. Each client carries a fixed list of paths and refuses any other method or path before the
network is touched.

**Never fetched:** git history, other branches, pull requests, issues, releases, wikis, comments, Git LFS objects and
submodule contents. There is no clone, and no `git` binary or Git library on the hub. Submodules arrive as empty
directories and LFS files as pointer files; both are counted on the job and not followed.

Redirects are followed only to the provider's API host and its archive host (for GitHub, its code download host), over
HTTPS. A redirect to any other host, to plain HTTP, to a loopback or to a link-local address is refused. A custom
authentication header is dropped on a cross-host hop, and a redirect URL is never written into an error because
GitHub's carries a signed token.

## 4. Caps

| Cap | Default | When it is hit |
|---|---|---|
| Repositories per connection | 500 (`max_repos`) | The first 500 by name are scanned and the listing is marked `capped` on the connection. |
| Archive download | 500 MB (`max_archive_mb`), counted on the compressed bytes received | The job fails with class `too_large`. |
| Unpacked size | 2 GiB | The job fails with `too_large`; nothing partial is scanned. |
| Entries in the archive | 200,000 | The job fails with `too_large`. |
| One file | 100 MiB | The file is skipped and counted; the job can end `partial`. |
| Path depth | 64 | The job fails. |
| Scan time | 15 minutes | The job fails with `scan_timeout`. |
| Scan memory and CPU | 1 GiB, 2 CPUs | A scan that exceeds memory is stopped and fails. |
| Result size read back from the scan | 64 MiB | The job fails with `bad_result`. |
| Concurrent scans | 1 (`code_scan.scheduled.concurrency`, at most 4) | Later jobs wait as `queued`. |
| Job history | 90 days | Older jobs are pruned once a day. |

The archive reader writes only regular files and directories. Symbolic links, hard links, devices, FIFOs and sockets are
skipped and counted; a name that is absolute, contains `..` or resolves outside the job directory fails the job. File
modes are forced to 0600 and directories to 0700, so no unpacked file is ever executable.

## 5. Schedule

Times are **UTC**. `daily` runs once a day at `schedule_hour` (default 02:00 UTC); `weekly` runs about once every seven
days at that hour. A scheduler tick (once a minute) lists the connections whose slot has passed, lists their repositories
and queues one job for each, with a short random delay so a large connection does not start all at once. A connection
that has never been listed is due at once. **Scan now**, on a connection or a repository, queues jobs immediately, with
no delay and not twice for a repository that already has a queued or running job.

## 6. What a job status means

| Status | Meaning |
|---|---|
| `queued` | Waiting for a worker. |
| `running` | A worker is fetching or scanning. |
| `ok` | The scan finished; findings were stored and anything the repository no longer reports was retired. |
| `partial` | The scan finished but could not read part of the repository (for example a file over 100 MiB). Findings are added and updated; **nothing is retired**, because a repository that was not fully read proves nothing about what is gone. |
| `unchanged` | Same commit, scanner version and rule set as the last successful scan, or an empty repository. Nothing was downloaded or changed. |
| `failed` | The job stopped. The `error_class` says why and the repository's findings are left as they were. |

Error classes on a failed job:

| Class | Cause | What to check |
|---|---|---|
| `access_denied` | The provider refused the token (revoked, expired, or no read on this repository), or the token has lost a scope. | Replace the token; test the connection. |
| `credential_unavailable` | The hub could not read the connection's credential. | The credential exists and belongs to the tenant. |
| `invalid_source` | The repository, branch or commit is gone, or the connection no longer matches it. | The repository was renamed, deleted, or the default branch changed. |
| `unreachable` | The provider could not be reached, answered a server error or throttled the request, or a redirect was refused. | The provider's status and rate limit; the hub's egress rules ([EGRESS.md](EGRESS.md)). |
| `timeout` | A request to the provider ran out of time. | The network path to the provider. |
| `too_large` | An archive or unpacked-size cap was hit. | Raise `max_archive_mb` or exclude the repository. |
| `scan_timeout` | The scan took longer than 15 minutes. | A very large repository; scan it from its pipeline instead. |
| `unpack_failed` | The archive could not be read as specified. | Rare; see the hub log. |
| `scan_failed` | The scanner process exited with an error. | The hub log holds its message (never the source). |
| `bad_result` | The scanner's result did not pass the same validation the upload route applies. | Report it with the scanner version. |
| `interrupted` | The hub restarted while the job was running. | Nothing: the next schedule or **Scan now** queues it again. |
| `internal` | Anything else. | The hub log. |

A rate limit shows as `unreachable`; the job is retried on the next schedule, not in a loop.

**A listing that fails** (a rejected token, an unreachable provider, a rate limit, an unreadable credential) happens
before any repository is queued, so it is recorded as a failed job for the whole connection: `repository` is empty
(the console shows "Whole connection (listing)"), the `error_class` is the same word as above, and it appears in the
failures-by-class view and in `GET /api/v1/code/jobs?error_class=...`. The connection also shows
`last_listing_error_class`. **Scan now** on such a connection answers `502` (provider refused, unreachable or timed out)
or `409` (credential unavailable, invalid connection) with the class in the message, instead of an opaque 503. Neither
the token nor provider text is stored or returned. A scheduled listing is retried at the next slot; each Scan now that
fails adds one more row.

## 7. How a scheduled scan reaches the inventory

A scheduled scan is stored through the same path as an uploaded default-branch scan ([CODE_SCANNING.md](CODE_SCANNING.md),
section 10): the repository is the same source (its identity is the normalised URL, so a pipeline upload and a scheduled
scan of one repository are one row), findings are added or updated, and findings the repository no longer reports are
retired, except after a `partial` or failed scan. The newest default-branch scan of either kind owns the inventory. The
repository shows both its last upload and its last scheduled scan, and its scan mode (`upload`, `scheduled` or `both`).

**A repository that disappears.** If a repository is missing from three consecutive listings of its connection, it is
marked `not_visible`. Its findings stay until an admin removes the source; Kryptkeeper does not assume that a repository
the token can no longer see is a repository that is gone, since a token losing access looks the same.

## 8. Security model

The hub holds your CA keys, so a repository is treated as hostile input.

- **Child process.** The scanner runs as a separate process of the hub binary, in a directory created for that one job
  (mode 0700) under the hub's data directory. Its environment is empty apart from two memory and CPU limits: no database
  URL, no key path, no token. Standard input is closed. It has a wall-clock limit, a memory limit and at most two CPUs.
- **Result.** The hub reads back a JSON file, capped at 64 MiB, and validates it with the decoder the upload route uses.
  That type has no field for source text, snippets or key bytes, so only finding metadata can be stored.
- **Removal.** The job directory is removed when the child exits, on every path including a crash, and the hub removes any
  directory a killed process left behind each time it starts. Source code is on the hub's disk only for the length of one
  scan, and is never written to the database, the audit log, the hub log, a job record or an API response.
- **Token.** Resolved for each job in memory, never written to the job record, never in an error or log.
- **Tenants.** A connection belongs to one tenant. Another tenant cannot list, test or scan through it, and its jobs and
  repositories never cross.
- **Audit.** Creating, changing, testing, deleting and scanning a connection are audited.

If you need source code never to touch the hub's host at all, scan from your pipeline with `kryptkeeper-scan`
([CODE_SCANNING.md](CODE_SCANNING.md)). A separate scan worker that polls the hub for jobs is on the
[roadmap](../ROADMAP.md); it would use the same tables, API and console.

## 9. Running more than one hub

Run scheduled scans on **one hub replica**. 1.7 has no lock between replicas: each replica that has the setting on runs
its own scheduler, so two replicas would queue the same repositories twice, and each replica, when it starts, fails every
job that is still `running` as `interrupted`, including one that another replica is working on. Leave the setting off on
every replica but one (it is a start-up setting, so it can differ per replica through the environment variable). A lock
is a roadmap row.

## 10. Not proven here

Read this before relying on the feature. The wave's proof gate (the lab record
`docs/release/LIVE_RESULTS_SCHEDULED_SCANS_v1.7.md`, and the [preview register](../release/PREVIEW_REGISTER.md)) decides
when the Preview label goes. Until it is recorded, and for the cases below even afterwards:

- **GitLab** (gitlab.com and self-managed): written against GitLab's documentation and tested on recorded responses only.
  The archive redirect, whether a project or group token can read its own scopes, and the fork flag in lists are
  unconfirmed.
- **GitHub Enterprise Server**: the `/api/v3` base and where its archive redirect lands are unconfirmed. A host that
  redirects to a different archive host fails with `unreachable` until that host is allowed.
- **A GitHub App installation token**: not run. See the token table above.
- **the self-hosted forge and github.com**: see the lab record for what was run; anything it does not list is not proven.
- Branches other than the default, pull request comments, check runs, SARIF upload to a provider, webhooks, submodules and
  Git LFS content are not part of 1.7.
