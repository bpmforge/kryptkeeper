# Kryptkeeper 1.4.0

Kryptkeeper can now find the cryptography in your source code. `kryptkeeper-scan` is a command for your own CI
pipeline. Your source stays on your runner: findings go to GitHub code scanning (SARIF) and a CycloneDX CBOM, and,
if you choose, finding metadata goes to your hub. The scanner is marked **preview**. On 16 pinned public
repositories, a hand-triaged sample of 230 high and critical findings was 99.6% true (94.8% on a strict reading).
An earlier run scored 88.4%, and both are recorded in
[LIVE_RESULTS_CODE_SCAN_v1.4.md](LIVE_RESULTS_CODE_SCAN_v1.4.md).

Operator guide: [docs/ops/CODE_SCANNING.md](../ops/CODE_SCANNING.md). Rule reference:
[docs/ops/CODE_SCANNING_RULES.md](../ops/CODE_SCANNING_RULES.md).

## Added

- **`kryptkeeper-scan code`**, also available as `kryptkeeper scan code`. Both commands give identical output.
  - **Languages:** Go, Java, Python, JavaScript, TypeScript and C#, parsed with embedded tree-sitter grammars.
    No compiler or network access is needed.
  - **What it finds:**
    - broken hashes and ciphers;
    - insecure modes and static IVs;
    - short keys and weak key derivation;
    - disabled TLS verification;
    - private keys and weak certificates committed to the repository;
    - deprecated crypto libraries;
    - home-made cryptography and calls that bypass your own crypto wrapper;
    - every use of an algorithm a quantum computer breaks.
  - **Configuration:** a repository file `.kryptkeeper-scan.yaml` sets the profile, the fail threshold, test paths
    and wrappers.
  - **Accepting findings:** inline `kryptkeeper:ignore <rule> reason="..."` comments, or a committed baseline so
    that CI fails only on new findings. Exit codes are 0, 1 and 2.
- **CI integrations.** A GitHub Action that also works on Forgejo-compatible Actions servers, a GitLab CI
  template, a pre-commit hook, and snippets for Jenkins, Azure Pipelines and Bitbucket. Each runs the
  `ghcr.io/bpmforge/kryptkeeper-scan` image pinned by digest.
- **Hub upload.** `POST /api/v1/code/scans` accepts uploads from a single-purpose API key: role `code-scanner`
  with scope `code-scan:upload`. That key can reach no other route.
  - A new Code page lists repositories, findings with links to the file and line, and scans from the default
    branch and from other refs.
  - A committed private key that matches a live certificate in the same tenant becomes critical and links to that
    certificate.
  - Code usage appears in the CBOM, the executive summary and blast radius, and through the MCP tools
    `list_code_findings` and `get_code_finding`.
- **Binaries and image.** `kryptkeeper-scan` binaries for Linux, macOS and Windows on amd64 and arm64, and a
  distroless container image.

## Changed

- The crypto strength policy also applies to code findings, so `quantum_vulnerable` follows the tenant's profile.
- Certificates store a hash of their public key, so a committed key can be matched to a certificate. Existing
  certificates are filled in gradually.

## Not in this release

The following are on the [roadmap](../ROADMAP.md):
- `--changed-since`;
- C and C++ rules;
- a dedicated TSX grammar (`.tsx` files are scanned with the fallback lexer and marked degraded);
- following an algorithm across functions;
- fewer findings in test capability probes.

## Upgrade notes

- Four migrations, 000393 to 000396, on SQLite and Postgres, each with a rollback.
- New optional setting `KRYPTKEEPER_CODE_GIT_HOSTS`: the self-hosted Git hosts the Code page may link to. When it is
  unset, any host may be linked.
- Scanner environment variables: `KRYPTKEEPER_SCAN_API_KEY`, which is the only way to pass the key, and
  `KRYPTKEEPER_SCAN_HUB_URL`.
