# Scanning source code for cryptography (preview)

Kryptkeeper 1.4 adds `kryptkeeper-scan`, a command you run in your own pipeline. It reads a repository and reports
where the code uses cryptography: weak or broken algorithms, keys that are too short, TLS checks that are turned off,
home-made cryptography, private keys committed to the tree, crypto libraries that are deprecated, and every use of an
algorithm a quantum computer breaks. Every finding comes with guidance for the language it was found in.

Results go to a SARIF file (for GitHub code scanning), a CycloneDX CBOM, a JSON file and a text summary. If you want them
next to the keys and certificates you already track, the scan can also be uploaded to a hub. From 1.7 the hub can also fetch
and scan the default branch of your repositories on a schedule, with no pipeline step: see
[SCHEDULED_CODE_SCANS.md](SCHEDULED_CODE_SCANS.md) (preview). The scanner is marked
**preview** in the console and the API until it has been proven on real repositories (see [ROADMAP.md](../ROADMAP.md)).

**What it does not do:** run your build, a package manager or `git`; open a network connection unless you pass
`--upload`; write to your repository; look up CVEs in your dependencies (use OSV-Scanner or Dependabot for that);
find cloud keys or API tokens (use Gitleaks or similar); read compiled binaries. Section 11 lists what is planned.

## 1. Install

The scanner is a single static binary with no runtime dependencies. Pick one.

**Release archive.** Each release carries `kryptkeeper-scan_<version>_<os>_<arch>.tar.gz` (`.zip` on Windows) for Linux,
macOS and Windows on amd64 and arm64. Verify it the same way as the hub, against the signed `checksums.txt` (the
commands are in [deployment.md](../deployment.md), "Install from a signed release"), then:

```bash
tar xzf kryptkeeper-scan_<version>_linux_amd64.tar.gz
install -m 0755 kryptkeeper-scan /usr/local/bin/kryptkeeper-scan
```

**Container.** `ghcr.io/bpmforge/kryptkeeper-scan:<version>` is a distroless image that runs as a non-root user, with
`/kryptkeeper-scan` as its entry point. Mount the checkout read-only. Pin the image by digest in CI.

```bash
docker run --rm --read-only --tmpfs /tmp \
  -v "$PWD:/src:ro" -v "$PWD/kk-out:/out" \
  ghcr.io/bpmforge/kryptkeeper-scan:<version> \
  code /src --format sarif,cbom,text --output-dir /out
```

**From the hub binary.** `kryptkeeper scan code [path] [flags]` runs the same code with the same output. It reads no hub
configuration and opens no database.

## 2. Your first scan

```bash
kryptkeeper-scan code .
```

The path defaults to `.`. With no `--format` the text summary goes to standard output. A small example repository
(a Go service with a Python script, a deprecated Python library and a committed key):

```text
kryptkeeper-scan dev  rules 2026.12.0  profile nist-2030
scanned 8 files, skipped 0, partial: no
new findings: 4 high, 3 medium, 3 info   baselined: 0   suppressed: 1
HIGH     KK0108 code.key_below_policy        cmd/api/main.go:14 (main)  RSA 1024
HIGH     KK0110 code.tls_verify_disabled     cmd/api/main.go:16 (main)
HIGH     KK0301 code.private_key_committed   deploy.key:1  RSA 2048
HIGH     KK0253 code.insecure_mode           scripts/sign.py:8 (enc)  AES
MEDIUM   KK0101 code.broken_hash             cmd/api/main.go:12 (main)  MD5
MEDIUM   KK0401 code.dependency_deprecated   requirements.txt:1
MEDIUM   KK0251 code.broken_hash             scripts/sign.py:5 (digest)  MD5
INFO     KK0117 code.quantum_vulnerable      cmd/api/main.go:14 (main)  RSA 1024
INFO     KK0305 code.quantum_vulnerable      deploy.key:1  RSA 2048
INFO     KK0402 code.dependency_no_pqc_path  requirements.txt:1
exit 1: new findings at or above the fail threshold
```

(The scanner version reads `dev` in a local build and the release version in a release.) The `suppressed: 1` is a SHA-1 use
that carries an inline suppression (section 6). Each row is severity, rule id, finding code, file and line, the
enclosing function and, where the code states them, the algorithm and size. The rule id links to the entry in
[CODE_SCANNING_RULES.md](CODE_SCANNING_RULES.md), which has the guidance for each language.

### What is scanned

- **Source:** Go (`.go`), Java, Python, JavaScript (`.js`, `.mjs`, `.cjs`, `.jsx`), TypeScript (`.ts`, `.tsx`) and C#.
  The scanner reads what a call site states: `rsa.GenerateKey(rand.Reader, 1024)` is a 1024-bit RSA key, and
  `Cipher.getInstance("AES/ECB/PKCS5Padding")` is AES in ECB mode. A value it cannot resolve (read from configuration,
  built at run time) is recorded as a usage with algorithm `unknown`, never as a pass.
- **Dependencies:** `go.mod`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements*.txt`, `poetry.lock`,
  `Pipfile.lock`, `pom.xml`, `gradle.lockfile`, `*.csproj`, `packages.lock.json` and `Cargo.lock`. Each crypto library is
  matched against a catalogue built into the binary. The catalogue says what the library does, whether it is deprecated
  or unmaintained, and whether it has a post-quantum path. It is not a vulnerability database.
- **Key material:** PEM blocks, PKCS#12 and JKS containers, PuTTY `.ppk` files and base64 DER in string literals. A
  private key is parsed in memory to get its type, size and the SHA-256 of its public key. Key bytes never appear in any
  output, log or upload, and an encrypted key is never decrypted.
- **Skipped on purpose:** `.git`, anything your `.gitignore` files ignore, anything under `paths.exclude`, and symbolic
  links that leave the scan root. A file over 2 MB is skipped and listed in the summary (key containers are read up to
  1 MB). A file that cannot be read or parsed is also listed. Files that hit a deadline are listed as skipped, never dropped
  silently.
- Files a language detector could only read with its fallback parser are listed as degraded and their findings carry
  medium confidence.

## 3. Outputs and exit codes

`--format` takes a comma list of `sarif`, `cbom`, `json` and `text`. `--output-dir DIR` says where the files go; each is
written atomically, so a CI step never sees a half-written report.

| Format | File | Use |
|---|---|---|
| `sarif` | `kryptkeeper-scan.sarif` | SARIF 2.1.0. GitHub code scanning, or any SARIF viewer |
| `cbom` | `kryptkeeper-scan.cdx.json` | CycloneDX 1.6 cryptographic bill of materials: algorithms, certificates, related crypto material and libraries, with file and line evidence, never key values |
| `json` | `kryptkeeper-scan.json` | The scanner's own result (what `--upload` sends) |
| `text` | `kryptkeeper-scan.txt` | The summary above. Goes to standard output unless `--output-dir` is set |

SARIF results carry the fingerprint, `baselineState`, the fix suggestions for the safe cases (a TLS minimum version, a
verification bypass, a KDF iteration count; the scanner never edits files) and each suppression as an in-source
suppression with its reason. Critical and high findings are SARIF `error`, medium is `warning`, low and info are `note`.

| Exit code | Meaning |
|---|---|
| 0 | No new finding at or above the fail threshold |
| 1 | New findings at or above the fail threshold |
| 2 | Usage error, configuration error, scan error, or a partial scan |

The fail threshold is `--fail-on`, then `fail_on` in the config, then `high`. `none` never fails on findings. Three things
never count toward exit 1: suppressed findings, findings already in the baseline, and `code.quantum_vulnerable`, which is
the migration inventory and not a defect.

A scan that could not read part of the tree (a read error, a parse error, a deadline, or a symbolic link out of the root)
exits 2, because an unknown is never a pass. The summary shows `partial: yes`:

```text
scanned 1 files, skipped 1 (1 read error), partial: yes
new findings: none   baselined: 0   suppressed: 0
exit 2: the scan failed or was partial
```

`--allow-partial` makes it exit 0 or 1 on what was read. Files skipped for size do not make a scan partial.

## 4. The command line

```text
kryptkeeper-scan code [path] [flags]
```

| Flag | Meaning |
|---|---|
| `--config FILE` | Repository config (default `<path>/.kryptkeeper-scan.yaml`) |
| `--baseline FILE` | Baseline file (default `<path>/.kryptkeeper-scan-baseline.json`) |
| `--update-baseline` | Record the current findings as the baseline |
| `--format LIST` | Comma list of `sarif`, `cbom`, `json`, `text` (default `text`) |
| `--output-dir DIR` | Where output files go (default `.`; `text` then goes to a file, not standard output) |
| `--fail-on LEVEL` | `none`, `info`, `low`, `medium`, `high` or `critical` (default from the config, then `high`) |
| `--profile NAME` | Crypto policy profile: `nist-2030` (default) or `cnsa-2.0` |
| `--changed-since REF` | Not available in 1.4. It exits 2 and says so (section 11) |
| `--upload` and `--hub URL` | Send the result to a hub. The key comes from `KRYPTKEEPER_SCAN_API_KEY`; without `--hub` the address comes from `KRYPTKEEPER_SCAN_HUB_URL` |
| `--ca-file FILE` | PEM bundle trusted in addition to the system roots, for `--upload` |
| `--repo-url URL`, `--commit SHA`, `--ref REF`, `--default-branch NAME` | Upload metadata (section 10) |
| `--allow-partial` | Exit 0 or 1 even when part of the tree could not be scanned |
| `--sarif-new-only` | Leave baselined and suppressed findings out of the SARIF. GitHub code scanning ignores SARIF baseline states and in-source suppressions, so without this every accepted finding appears as an open alert; the GitHub Action sets it on github.com |

Only one path may be given, and flags can come before or after it. `--hub` without `--upload`, or `--upload` with
neither `--hub` nor `KRYPTKEEPER_SCAN_HUB_URL`, is a usage error (exit 2), as is a `--fail-on`, `--profile` or `--format` value the scanner does not know. The
API key is only ever read from the environment, so it never appears in a process listing or a CI log.

The profile is the same crypto policy the hub applies to your keys and certificates, so a rule means the same thing in a
pull request and in a KMS. `cnsa-2.0` judges against the NSA CNSA 2.0 suite and timeline instead of the default.

## 5. The repository config

`.kryptkeeper-scan.yaml` at the scan root. Every key is optional, and a key the scanner does not know is an error (exit
2), so a misspelling never silently does nothing. A flag overrides the config. This repository's own file is the worked
example:

```yaml
profile: nist-2030
fail_on: high
paths:
  tests:
    - "**/*_test.go"
    - "**/testdata/**"
    - "**/test/**"
    - "**/__tests__/**"
    - "**/tests/**"
    - "ui/src/test/**"
    - "**/*.test.ts"
    - "**/*.test.tsx"
```

| Key | Meaning |
|---|---|
| `profile` | `nist-2030` or `cnsa-2.0` |
| `fail_on` | `none`, `info`, `low`, `medium`, `high` or `critical` |
| `paths.exclude` | Patterns for files and directories that are not scanned at all. `.gitignore` syntax |
| `paths.tests` | Patterns for test code (below). Setting it replaces the default list |
| `wrappers` | Your approved crypto library, one language per entry (section 6) |
| `rules.disable` | Rule ids (`KK0402`) or finding codes (`code.dependency_no_pqc_path`) that are never reported |
| `rules.severity` | A severity per finding code. Raising is allowed, and lowering is recorded in the output |

### Test paths and excludes

They do different things. `paths.exclude` removes files from the scan, so nothing in them is reported or counted.
`paths.tests` keeps the files in the scan but treats them as test code:

- a committed private key or key container under a test path is `low` instead of `high`, because test fixtures often carry
  throwaway keys. When you upload, the hub still raises a key that matches a live certificate;
- the home-made cryptography rules do not run on test files.

The default test paths are `**/*_test.go`, `**/testdata/**`, `**/test/**` and `**/__tests__/**`. Write the list out in your
own config if you extend it, as above. Use `paths.exclude` for code you do not own and will not fix, such as `vendor/**`.

## 6. Wrappers

If your team has its own crypto library ("always call `cryptokit`, never `crypto/sha256` directly"), name it:

```yaml
wrappers:
  - go: example.com/shop/internal/cryptokit
  - java: com.example.crypto
```

Each entry has exactly one language key and a package prefix, matched by whole path segment (`example.com/kit` does not
cover `example.com/kit2`). A JavaScript wrapper covers TypeScript files and the other way round.

- Calls through the wrapper are recorded as compliant usage and counted in the CBOM.
- A direct call to a crypto primitive anywhere else is `code.wrapper_bypass` (medium, rule KK0503). A call counts when one
  of the scanner's rules recognises it. In 1.4 that means a primitive the rules know about, so a plain SHA-256 call outside
  the wrapper is not reported.
- The wrapper's own code is where primitives belong: it is exempt from the home-made cryptography rules and is never
  downgraded as test code. Every other rule runs on it, and a severity override can raise a finding there but never lower it.

**No wrapper, no bypass.** A repository with no `wrappers` entry for a file's language never raises
`code.wrapper_bypass` for that language. The rule is only a statement about the team's own policy. In the example run in
section 2 there are no wrappers, and none is reported.

With the `cryptokit` wrapper above, the same example repository reports four `code.wrapper_bypass` results:

```text
MEDIUM   KK0503 code.wrapper_bypass         cmd/api/main.go:12 (main)  MD5
MEDIUM   KK0503 code.wrapper_bypass         cmd/api/main.go:14 (main)  RSA 1024
MEDIUM   KK0503 code.wrapper_bypass         cmd/api/main.go:19 (extra)  MD5
MEDIUM   KK0503 code.wrapper_bypass         internal/legacy/cache.go:7 (CacheKey)  SHA-1
```

## 7. Baseline

A baseline lets a repository with existing findings adopt the scanner without every build failing. Only new findings can
fail the build (`baselined: 10` in the output below).

```bash
kryptkeeper-scan code . --update-baseline    # writes .kryptkeeper-scan-baseline.json; exits 0
git add .kryptkeeper-scan-baseline.json
```

```text
scanned 9 files, skipped 0, partial: no
new findings: none   baselined: 10   suppressed: 1
exit 0: no new findings at or above the fail threshold
```

The file is sorted so it diffs cleanly in review. Entries are keyed by a fingerprint of the rule, the file, the enclosing
function and the normalised statement, not the line number, so moving code within a file does not make a finding new.
Findings suppressed inline are not written to the baseline. In SARIF, baselined findings stay in the report with
`baselineState: unchanged`.

**Give each entry a reason.** The scanner writes the entries and never a reason. Add `"reason"` by hand; it is kept when
you run `--update-baseline` again:

```json
{
  "fingerprint": "5244feed45627abfe65823447ef4fc4c",
  "rule_id": "KK0101",
  "path": "cmd/api/main.go",
  "reason": "session id hash is checked against a legacy client; tracked in SEC-123"
}
```

The scanner does not require one (the repository for this scanner does, in its own CI). A baseline entry with no reason
is an accepted risk nobody explained, so review the file like code. Updating the baseline records every finding that is
present, including new ones, so review the diff before committing it. The baseline file is JSON with `version: 1`, and the
scanner rejects an unknown key or version.

## 8. Suppressions

A comment on the line of the finding or the line above, naming the rule id or the finding code, with a reason:

```go
// kryptkeeper:ignore code.broken_hash reason="cache key, not security"
return sha1.Sum([]byte(s))
```

- A list of ids is comma-separated: `kryptkeeper:ignore KK0101,code.tls_old_version reason="..."`.
- **A reason is required.** A marker without one suppresses nothing and raises `code.suppression_without_reason` (rule
  KK0000, medium) on the comment itself. That finding cannot be suppressed.
- The marker must follow a comment introducer on its line (`//`, `#`, `/*`, `--`, `;` or `'`). A string literal that
  mentions the word is not a suppression.
- Prose that quotes the marker is ignored when the marker is followed directly by another character, such as the closing
  backtick in ``a `kryptkeeper:ignore` comment``. A marker followed by a space is read as a real one.
- Suppressed results stay in the SARIF with an in-source suppression and their reason, and are uploaded the same way, so an
  auditor can see every one.

## 9. CI

Every wrapper runs the same container, pins it by digest, mounts the checkout read-only and fails the job on exit 1 or 2.

| CI | What to use |
|---|---|
| GitHub Actions | `bpmforge/kryptkeeper/integrations/ci/github-action@<tag or commit sha>`. It runs the scan, uploads the SARIF to code scanning and fails on new findings. Give the job `security-events: write` |
| the self-hosted forge and Forgejo Actions | The same action, without `permissions:`. These servers have no code scanning, so the action keeps the SARIF and CBOM as a workflow artifact named `kryptkeeper-scan` |
| GitLab CI | `integrations/ci/gitlab/kryptkeeper-scan.gitlab-ci.yml`, included by URL. It needs a Docker daemon (the distroless image has no shell for GitLab's own executor). Reports are kept as plain artifacts. It has not yet run on GitLab.com ([ROADMAP.md](../ROADMAP.md), "Code scanning template proven on GitLab") |
| pre-commit | `.pre-commit-hooks.yaml` at the repository root. In 1.4 it runs a full scan, not only the staged files (section 11) |
| Jenkins, Azure Pipelines, Bitbucket Pipelines | [Jenkins](../../integrations/ci/snippets/jenkins.md), [Azure Pipelines](../../integrations/ci/snippets/azure-pipelines.md) and [Bitbucket Pipelines](../../integrations/ci/snippets/bitbucket-pipelines.md) snippets using the container |

A minimal GitHub workflow:

```yaml
name: crypto-scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full commit sha>
      - uses: bpmforge/kryptkeeper/integrations/ci/github-action@<tag or commit sha>
        with:
          fail-on: high
```

The action's inputs are `path`, `fail-on`, `profile`, `config`, `baseline`, `upload`, `hub-url`, `default-branch` and
`image`; its outputs are `sarif`, `cbom` and `exit-code`. Its README has the details. The action's `upload` mode is
described in section 10.

A scan that fails on exit 1 shows the new findings in the job log (the text summary is printed) and, on GitHub, as code
scanning alerts on the pull request. Fix them, add an inline suppression with a reason, or run `--update-baseline`.

## 10. Upload to a hub

Uploading is optional. It adds the repository to the hub's **Code** page, keeps the history of scans and, for a committed
private key, checks whether the key belongs to a certificate the hub tracks.

### Mint a key that can only upload

Create an API key with role `code-scanner` and the single scope `code-scan:upload`. You need an admin session, and the
hub needs API key minting on (`APP_API_KEY_PEPPER` and `APP_API_KEY_AUTH_ENABLED`). The `principal_id` is a service name
of your choice, not a person.

```bash
curl -sS -X POST https://kryptkeeper.example.com/api/v1/api-keys \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H 'Content-Type: application/json' \
  -d '{"name":"shop-ci","principal_id":"svc-shop-ci","role":"code-scanner","scopes":["code-scan:upload"],"expires_at":"2027-12-01T00:00:00Z"}'
```

The response holds the key in `data.token`, shown once. Store it in your CI's secret store, never in the repository or in
a flag.

What the key can and cannot do:

- It opens `POST /api/v1/code/scans` and nothing else. It cannot read repositories, findings, certificates or any other
  route, and it cannot change anything but the code inventory of its own tenant.
- The scope and the role only work together. Minting a `code-scanner` key with any other scope, or the scope on any other
  role, is refused, so a leaked CI secret can add findings and do nothing else.
- The tenant comes from the key, never from the upload.
- Each key is limited to 30 uploads a minute, and an upload is capped at 20 MiB and 20,000 findings.
- Revoke it with `DELETE /api/v1/api-keys/{kid}`. Every upload is audited as `code_scan.upload`.

### Send the scan

```bash
export KRYPTKEEPER_SCAN_API_KEY=...        # from the CI secret store
kryptkeeper-scan code . --format sarif --upload --hub https://kryptkeeper.example.com
```

On success the scanner prints one line to standard error and the exit code is the scan's own:

```text
uploaded: scan <scan id>, <outcome>, 7 finding(s), 7 new
```

The repository URL, commit and ref come from the CI's own variables for GitHub, the self-hosted forge and Forgejo Actions
(`GITHUB_SERVER_URL`, `GITHUB_REPOSITORY`, `GITHUB_SHA`, `GITHUB_REF`) and for GitLab CI (`CI_PROJECT_URL`,
`CI_COMMIT_SHA`, `CI_COMMIT_REF_NAME`, `CI_DEFAULT_BRANCH`). On other systems, or to override, pass `--repo-url`, `--commit`,
`--ref` and `--default-branch NAME`. The default branch matters (see "What the hub does with it"), and GitHub sets no variable for it, so pass the
name. The scanner reads the hub address from `--hub`, or from `KRYPTKEEPER_SCAN_HUB_URL` when `--hub` is not
given; the CI templates set that variable from the CI's secret store.

An upload that fails is exit 2, and a refusal from the hub shows its message (never the key).

### TLS

The hub URL must be `https`. Plain `http` is accepted only for `localhost` and loopback addresses. Certificate and host
name verification are never switched off. If the hub uses a private CA, trust it for this command with a PEM bundle:

```bash
kryptkeeper-scan code . --upload --hub https://kryptkeeper.example.com --ca-file ./hub-ca.pem
```

The bundle is added to the system roots; it does not replace them. A plain-`http` hub address gives exit 2 with
`hub URL must be https (plain http is accepted only for localhost)`.

### What is uploaded

Finding metadata only. Per finding: rule id, finding code, severity, confidence, file path, line, language, algorithm,
mode, curve, key size, fingerprint, baseline state, and for a key the SHA-256 of its public key. For a suppressed
finding, the suppression kind and the reason text you wrote in the comment (cut to 512 bytes); do not put anything in a
reason you would not want the hub's users to read. Per scan: the repository as `host/owner/name` (user information is
stripped), commit, ref, whether the ref is the default branch, scanner and rule set version, profile and whether the scan
was partial.

**Never** source text, code snippets or key material. The upload body is built from a type that has no field for them, and
the hub refuses a body with a field it does not know.

### What the hub does with it

- **Only the default branch moves the inventory.** A scan of the default branch adds what it reports and retires what the
  repository no longer reports. A partial scan retires nothing. A scan of any other ref is kept as a scan record with its
  counts and changes no asset.
- The hub judges again with the tenant's own crypto policy profile. If the pipeline ran under a different profile, the
  repository page says so.
- **A committed key that belongs to a live certificate** is raised to critical and linked to that certificate, so the
  blast radius shows the endpoints that serve it. This is the finding a general secret scanner cannot make.

### In the console

**Code**, in the Crypto estate group with a Preview badge, lists each repository with its last scan, commit, ref, findings
by severity and the number of quantum-vulnerable usages. A repository page shows the findings, highest severity first, each
location linked to the file and line at that commit on the Git host (no code is shown, because the hub has none), the
default-branch and other-ref scans, and a banner when a committed key matches a live certificate. Links are built only for
`https` hosts. Set `KRYPTKEEPER_CODE_GIT_HOSTS` on the hub to a comma list of self-hosted Git hosts to restrict where the links
may point (github.com and gitlab.com are always allowed once it is set).

The same data is in the API (`GET /api/v1/code/repositories`, `GET /api/v1/code/repositories/{id}` and
`GET /api/v1/code/repositories/{id}/scans`), in the CBOM and executive summary, and to an assistant through the MCP read
tools `list_code_findings` and `get_code_finding`. Kryptkeeper proposes no change to your code, and the MCP server has no
write tool for it.

## 11. What the scanner does not do

Each of these is a row in [ROADMAP.md](../ROADMAP.md).

| Not done | Today | Planned |
|---|---|---|
| Limit a scan to files changed since a commit | `--changed-since REF` exits 2. A full scan already fails only on new findings through the baseline. The pre-commit hook scans the whole repository | Later |
| Parse React TSX files with their own grammar | Done in 1.7: `.tsx` files are parsed with the TSX grammar | Shipped |
| Scan C and C++ code that uses OpenSSL | Dependencies and committed keys are found in any repository, but there are no API rules for C or C++ | Later |
| Scan Kotlin, Rust, Ruby, PHP and Swift code | The same: dependencies and keys only | Later |
| Raise "no post-quantum path" only for libraries the code calls | Done in 1.7: `code.dependency_no_pqc_path` (KK0402) is raised only for a library whose key exchange or signatures the code calls | Shipped |
| Follow an algorithm through the code | An algorithm chosen in another function, read from configuration or picked at run time is reported as `unknown` | Later |
| Type-resolved Go analysis | Go is read without building the module, so a method called on a variable whose type comes from another package can be missed | Later |
| Apply the safe fixes | They are suggestions in the SARIF; applying them is up to you or your editor | Later |

Scans of compiled binaries and importing other scanners' findings are also not done. Hub-scheduled scans of repositories
are in 1.7 as a preview: [SCHEDULED_CODE_SCANS.md](SCHEDULED_CODE_SCANS.md).

## 12. Rule reference

[CODE_SCANNING_RULES.md](CODE_SCANNING_RULES.md) lists every rule with its id, finding code, default severity,
confidence, condition, references and guidance. It is generated from the rules built into the scanner, so it cannot
drift. After changing a rule, regenerate it with `go run scripts/codescan/gen-rule-reference.go`.
