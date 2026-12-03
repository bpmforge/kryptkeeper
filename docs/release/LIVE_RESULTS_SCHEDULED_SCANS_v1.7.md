# Live results: hub-scheduled repository scans (W45-15), v1.7, the self-hosted forge and GitHub

- Date: 2026-12-03
- Commit: 303fb9f0 plus the uncommitted W45 work in the shared checkout at build time (branch feat/v1.7-scheduled-scans). Scanner version `dev`, rule set 2026.12.0, profile `nist-2030`.
- Scope: the "Lab, the self-hosted forge" case of the 1.7 proof gate. The GitHub case is the last section.
- Environment: a self-hosted the self-hosted forge, reached over the internet with a read-only access token (scopes `read:repository`, `read:organization`, `read:user`; created for this run and to be deleted afterwards). The repository scanned is this project's own, default branch `main`, head `2e2f3950`.
  - Run 1 (main run): hub on an Apple-silicon Mac, SQLite, plain HTTP on 127.0.0.1, throwaway data directory and secrets (random per run), `KRYPTKEEPER_CODE_SCAN_SCHEDULED_ENABLED=true` set in the environment before start (the setting needs a restart), a `pki-admin` API key minted on the throwaway hub, and the hub talking to the provider directly.
  - Run 2 (request evidence): the same hub built for `linux/arm64` in a container, with a recording TLS proxy in front of the provider (see check c).
- Result (the self-hosted forge): **PASS on all six checks.** GitHub: **FAIL as shipped (archive download answers 415), PASS with a one-line scratch patch**; see the last section. Four observations that are not failures but that the lead should read (section "Observations").

## Summary

the self-hosted forge run (commit 303fb9f0 build) and GitHub run (commit 9177676b build, plus one local-only patch, see the GitHub section):

| Check | the self-hosted forge | GitHub |
|---|---|---|
| Archive download as shipped | works | **FAIL: HTTP 415** (bug, below); PASS with a one-line scratch patch |
| Scan now: job `ok` | PASS | PASS (patched build) |
| (a) Parity with a pipeline scan | PASS, 592 of 592 | PASS, 592 of 592 |
| (b) Second run `unchanged`, no second archive | PASS | PASS |
| (c) GET only, exact paths | PASS | PASS |
| (d) Leak checks | PASS | PASS |
| (e) Job directory cleaned | PASS | PASS |
| (f) Invalid token; `too_large` | PASS (listing failure then had no job row, fixed in 9177676b) | PASS, with a failed job row `access_denied` |

the self-hosted forge detail table (the first run):

| Check | Result |
|---|---|
| Test connection (matched count, write warning) | PASS (see observation 1 for the warning) |
| Scan now: job `ok`, commit, counts | PASS |
| (a) Findings equal a pipeline scan of the same commit | PASS, 592 of 592 identical |
| (b) Second Scan now is `unchanged`, no second archive download | PASS |
| (c) Read-only: only GET requests, exact paths | PASS |
| (d) Leak checks (token, source marker) | PASS, 0 hits |
| (e) Job directory cleaned | PASS |
| (f) Failure rows: invalid token, `too_large` | PASS for `too_large`; invalid token fails as `access_denied` on the connection, not as a job row (observation 2) |

## Connection and Test connection

Created through the API (`POST /api/v1/code/connections`): provider `forge`, the provider's base URL, owners one account, include `kryptkeeper`, schedule `daily`, defaults for the rest (500 repositories, 500 MB archive, 02:00 UTC). The response holds a credential reference only; the token is not returned.

`POST /api/v1/code/connections/{id}/test`:

| Field | Value |
|---|---|
| `ok` | true |
| owner listed / matched | 49 listed, 1 matched (the include pattern) |
| `capped` | false |
| `token_can_write` | true |
| `write_known` | false |
| `write_detection` | `repository-permissions` |
| warning | `code.connection_token_can_write` |

The token's scopes are read-only, so this warning is the role fallback (the self-hosted forge has no endpoint that reports a token's scopes; the hub reads `permissions.push` on the repository, which reflects the account's role, not the token). See observation 1.

## Scan now

| Field | Value |
|---|---|
| Job status | `ok` |
| Commit | `2e2f3950ca4cb1e1996754231727f0977093afb1` |
| Files / bytes unpacked | 6,481 / 68,778,047 |
| Skipped links, special, large; submodules; LFS pointers | 0, 0, 0; 0; 0 |
| Findings stored | 592 (high 25, medium 36, info 512; 22 new on the first scan, all new) |
| Job time (started to finished) | 10.3 s on the Mac, including the download (33.9 MB compressed) and ingest |
| Peak memory (largest process sampled every 0.3 s, hub or its scanner child) | about 272 MiB |
| Repository link | scheduled scan recorded with `scan_mode` of the connection and the commit |

The same job in the Linux container, behind the proxy: `ok`, 6,481 files, 592 findings, 21.2 s (the proxy buffers the whole archive in Python before relaying it), peak about 249 MiB.

## (a) Findings equal a pipeline scan of the same commit

The exact commit was exported with `git archive 2e2f3950...` into a scratch directory (6,481 files, the same count the hub unpacked) and scanned with the same binary and arguments the hub's child uses: `kryptkeeper scan code . --format json --output-dir <dir> --allow-partial`. That scan took 2.6 s and about 243 MiB.

Compared: the pipeline scan's `findings` against the hub's stored `code_usage` assets (key: fingerprint = `native_id`; fields: rule id, path, line, severity, finding code).

| Set | Count |
|---|---|
| Pipeline scan findings | 592 |
| Hub stored findings | 592 |
| Fingerprints only in one side | 0 |
| Any field different for a shared fingerprint (rule id, path, line, severity, code) | 0 |

There is no difference to explain: the provider's archive of the commit contains the same 6,481 files as `git archive`, and the repository's own `.kryptkeeper-scan.yaml` and baseline are read in both paths.

## (b) Second Scan now on the same commit

The second job is `unchanged` (0 files, 0 findings, 0.34 s on the Mac, 1.35 s behind the proxy), with the same commit, scanner version and rule set. The stored findings did not change. In the proxy log (check c) the second scan made three requests (two listing requests and the branch lookup) and **no archive request**; the archive was requested once for the whole run, by the first scan.

## (c) Read-only evidence

The hub refuses loopback destinations (`egress: destination blocked: 127.0.0.1`; docs/ops/EGRESS.md), so the recording proxy listened on the container's private address, with a self-signed certificate that the hub trusted through `SSL_CERT_FILE`. The proxy forwarded each request unchanged to the provider and wrote the method, the path with its query, the status and the byte count. It never logged a header.

Every request in the run (run 2, good connection, in order):

```
GET /api/v1/user                                   200   (test connection)
GET /api/v1/user/orgs?limit=50                     200
GET /api/v1/user/repos?limit=50                    200
GET /api/v1/orgs/<owner>/repos?limit=100&page=1    404   (owner is a user, not an organisation)
GET /api/v1/users/<owner>/repos?limit=100&page=1   200
GET /api/v1/orgs/<owner>/repos?limit=100&page=1    404   (first Scan now: listing)
GET /api/v1/users/<owner>/repos?limit=100&page=1   200
GET /api/v1/repos/<owner>/kryptkeeper/branches/main               200
GET /api/v1/repos/<owner>/kryptkeeper/archive/<sha>.tar.gz        200  33,896,739 bytes
--- second Scan now, same commit ---
GET /api/v1/orgs/<owner>/repos?limit=100&page=1    404
GET /api/v1/users/<owner>/repos?limit=100&page=1   200
GET /api/v1/repos/<owner>/kryptkeeper/branches/main               200
```

Result: **only GET**, a fixed set of seven paths, no redirect (the archive answered 200 directly), and no request for history, branches other than the default, issues, pull requests, releases or wikis. The failure runs added only the same GETs (below).

Provider-side evidence (the token's last-used time) could **not** be read: the self-hosted forge's token listing (`GET /users/{user}/tokens`) answers 401 to token authentication and needs the account's password, and the token record the lead supplied carries a zero `last_used_at` from before the run. This is open for the lead, who can read "last used" under the account's Applications page, or through that endpoint with basic authentication.

## (d) Leak checks

Searched every file under both run directories (hub data directory with the SQLite database and WAL, hub logs, the proxy log, container output, and every API response saved from the run) with a fixed-string search:

| Needle | Hits |
|---|---|
| The full token (40 characters) | 0 |
| The token's last eight characters | 0 |
| A source marker (a call expression from a scanned test file that the scanner flags) | 0 |
| A second source marker (an error string from the same file) | 0 |

The files of the harness itself that hold the token as request input were deleted after use. The token was only in the process environment (container) and the hub's outbound credential store (sealed). Findings carry path, line and rule id; no source text is stored.

## (e) Job directory

`<data dir>/codescan-jobs` was empty after the first job, after the unchanged job, and after the failure jobs, in both runs.

## (f) Failure rows

| Case | Result |
|---|---|
| Garbage token on a second connection, Test connection | `ok: false`, `error_class: access_denied`, no owners, no warnings. Proxy log: `GET /api/v1/user` answered 401. |
| Same connection, Scan now | API answers **503 "code connections unavailable"**; the connection shows `last_listing_status: failed`, `last_listing_error_class: access_denied`; the hub log line is `access_denied: forge: HTTP 401: gitprovider: token rejected`. No token in any of them. No job row is created (the listing failed before any repository was queued). |
| Good token, `max_archive_mb: 1` | Job `failed`, `error_class: too_large`, 0 files, 0 findings, no job directory left behind. The hub stopped reading the archive at the cap (the proxy then logged a broken pipe while relaying the full 33.9 MB, which is the proxy, not the hub). |

## Observations

1. **Write warning on a read-only token.** The token has read scopes only, yet Test connection says `token_can_write: true` with the `code.connection_token_can_write` warning and `write_known: false`. Cause: the fallback reads the account's role on the repository (admin and push were true), which is an upper bound. The design says a token that can write is accepted with the warning; here it over-warns. The console text must say that the answer is an upper bound for the self-hosted forge (the docs already say so), and the warning cannot be cleared for an account that owns the repository, whatever the token's scopes.
2. **Listing failure is not a job row.** The ops doc (SCHEDULED_CODE_SCANS.md, section 6) says a revoked token gives a `failed` job with class `access_denied`. A token rejected at listing time shows only on the connection (`last_listing_error_class`) and as an opaque 503 to Scan now; `GET /api/v1/code/jobs?error_class=access_denied` finds nothing and the "failures by class" view stays empty. A job-level `access_denied` needs the token to be rejected after listing (for example revoked while a job is queued), which was not produced here.
3. **Loopback providers are refused.** A recording proxy cannot sit on 127.0.0.1; it needs a private address. Already documented (EGRESS.md), recorded here because it shaped the method.
4. **Memory is far below the cap.** Peak about 250 to 270 MiB for 68 MB of source against the 1 GiB cap.

## What was not run

- A scan at the scheduled hour. Scan now was used; the schedule itself (daily 02:00 UTC, jitter) is covered by the scheduler tests, not by a wall-clock wait.
- A job-level `access_denied` (observation 2) and a provider rate-limit answer.
- A repository larger than this one, or an archive with symbolic links, submodules or LFS pointers (the job counted zero of each).

## Cleanup

Both hubs and the container were stopped; the throwaway data directories stay under the scratchpad and hold no token. The read-only the self-hosted forge token and the GitHub fine-grained token are to be deleted by their owners. Nothing was written to the provider.

## GitHub: the public repository on github.com

- Date: 2026-12-03. Build: commit 9177676b (includes the listing-failure job rows and the honest write-scope warning). Hub for `linux/arm64` in a container, SQLite, throwaway secrets, `KRYPTKEEPER_CODE_SCAN_SCHEDULED_ENABLED=true`.
- Target: the public repository `bpmforge/kryptkeeper`, default branch `main`, head `5b82d1fb82f0617078903492b5460b53823ab891`. Provider `github`, no base URL (the default API host), owner `bpmforge`, include `kryptkeeper`.
- Token: a **fine-grained personal access token** created for this run by the repository owner, resource owner the organisation's account, access "Public repositories (read-only)", no further permissions, expiring 2027-01-02. It is read-only by construction, but a fine-grained token exposes no scope header and no endpoint reports its grant.
- Recording method: the container's `/etc/hosts` maps `api.github.com` and `codeload.github.com` to a recording TLS proxy on a private address (loopback is refused by the hub's egress guard); the hub trusts the proxy certificate through `SSL_CERT_FILE`, and the proxy forwards each request unchanged to the real GitHub addresses. It logs method, host, path (no query, no header) and the rate-limit headers. The redirect is therefore the real one.

### Test connection

`ok: true`; owner listed 16, matched 1; `token_can_write: false`, `write_known: false`, `write_detection: repository-permissions`, one warning `code.connection_token_scope_unverified` ("the provider does not report this token's scope; use a read-only token"). So with 9177676b the hub does not claim the token is read-only and does not claim it can write; it says it cannot tell. This is the honest answer for a fine-grained token, and no `code.connection_token_can_write` warning appears.

### Bug: GitHub archive download answers 415 as shipped

Both Scan now jobs on the good connection (and the `max_archive_mb: 1` one) **failed with `unreachable`** (`github: HTTP 415`). Cause: the shared download path sends `Accept: application/octet-stream` (`internal/gitprovider/base.go`, `download`), which GitHub's `/repos/{o}/{r}/tarball/{sha}` refuses with 415. Checked directly: that header gives 415; `application/vnd.github+json`, `*/*` or no Accept header gives `302` to `codeload.github.com`, which then answers 200. A failing run was kept (proxy log: `GET /repos/.../tarball/<sha> 415`, no codeload request). The rest of this section ran with a **scratch copy of the tree** in which only that header was left unset for provider `github`; nothing in the repository was changed. The repository needs the fix before the GitHub case can be called passed as shipped. the self-hosted forge and GitLab are not affected by this header (the self-hosted forge ran as shipped).

### Scan now (patched build)

| Field | Value |
|---|---|
| Job status | `ok` |
| Commit | `5b82d1fb82f0617078903492b5460b53823ab891` (equals `git clone --depth 1` HEAD and the API's `commits/heads/main`) |
| Files / bytes unpacked | 5,579 / 53,892,855 |
| Findings stored | 592 |
| Job time | 19.4 s (container, through the recording proxy; 29.9 MB compressed archive) |
| Peak memory | about 246 MiB |

### (a) Parity

`git archive HEAD` of a fresh shallow clone (5,579 files, the same count the hub unpacked) scanned with the same arguments: 592 findings. Hub stored: 592. Fingerprints only on one side: 0; rule id, path, line, severity and code differ for none. The public repository is a snapshot of the development tree, and it happens to produce the same count as the the self-hosted forge run's 592; they are different commits.

### (b) Second Scan now

`unchanged`, 0 files, 0.4 s. The proxy log shows one request for the second scan, `GET /repos/bpmforge/kryptkeeper/commits/heads/main`, plus the listing; **no tarball request and no codeload request**.

### (c) Requests and redirect

Per scan of a changed commit, after the listing (`GET /user`, `/user/orgs`, `/user/repos`, `/orgs/bpmforge/repos` which answers 404 because the owner is a user, `/users/bpmforge/repos`):

```
GET api.github.com/repos/bpmforge/kryptkeeper/commits/heads/main      200
GET api.github.com/repos/bpmforge/kryptkeeper/tarball/<sha>           302  Location: https://codeload.github.com/bpmforge/kryptkeeper/legacy.tar.gz/<sha>
GET codeload.github.com/bpmforge/kryptkeeper/legacy.tar.gz/<sha>      200  29,939,102 bytes
```

**Only GET.** The 302 was followed to `codeload.github.com` and to no other host. GitHub's signed query on the redirect was not logged. The proxy sees the hub's headers unredacted, and the log holds none.

Rate-limit headers, as sent by GitHub on the API host: `x-ratelimit-limit: 5000`, `x-ratelimit-resource: core`, remaining dropping by one per call (4944 at the first call; 4923 after the last), reset at one fixed time. The commit lookup (`application/vnd.github.sha`) reported its own counter (limit 5000, used 7 to 12 over the run), a separate bucket from the listing calls. Calls per scan: 5 for the test, 3 or 4 for the listing and commit lookup of each scan, 1 for the archive. Nothing near the limit.

### (d) Leak checks

Fixed-string search of both GitHub run directories (data directory with database and WAL, hub log, proxy log, container output, all API output): the full token (93 characters) 0 hits, its last eight characters 0 hits, a source line flagged by the scanner (`rsa1024, _ := rsa.GenerateKey...`) 0 hits. The one match for the string `github_pat_` is the harness script that builds the garbage token for the failure case, not hub output.

### (e) Job directory

`codescan-jobs` was empty after the scans and after the failure runs.

### (f) Failure rows

| Case | Result |
|---|---|
| Garbage fine-grained-shaped token, Test connection | `ok: false`, `error_class: access_denied`, no warnings; proxy: `GET /user` 401 |
| Same connection, Scan now | API answers **502 `bad_gateway` "repository listing failed: access_denied"**; a **failed job row** is created with `error_class: access_denied`, an empty repository name; `failures_by_class` shows `access_denied: 1`; the connection shows `last_listing_error_class: access_denied` (fixes the self-hosted forge observations 2 and part of 1 below) |
| Good token, `max_archive_mb: 1` | `failed`, `too_large`, 0 files; the proxy logged the client closing early (the hub stopped reading at the cap) |

### Not proven on GitHub

GitHub Enterprise Server and an App installation token (as the design anticipated), a fine-grained token scoped to named private repositories (this token reads public repositories only), and the schedule firing at its hour.
