# Live results: source code scanning, 1.4

**Status: precision target met on the second run, not the first. Speed target met. 2026-12-02.**
The design's bar (W42-00, "Acceptance") is a hand-triaged sample of at least 200 high and critical
results that is at least 90% true. The first run scored 88.4% and failed. Nine defect classes were
fixed (commit `6f3dd583`), and a fresh sample of 230 rows that excludes every row of the first run
scored 99.6% (94.8% on the strict reading below). The first number stays in this file. The metric was
not changed between runs.

## Corpus

Sixteen public repositories at pinned commits, scanned with the default configuration (profile
nist-2030, default test paths, no baseline, `--allow-partial --fail-on none`). Most are crypto
libraries or have crypto-heavy test suites, so this corpus is hard on precision and says little about
recall in ordinary application code.

| Repository | Commit | Findings (second run) |
|---|---|---|
| bc-csharp | `0d0c61257d` | 294 |
| bc-java | `cd06f72913` | 4,985 |
| circl | `31be93db47` | 47 |
| clean-architecture | `40c474364a` | 0 |
| crypto-js | `ac34a5a584` | 0 |
| elliptic | `9b77436a59` | 3 |
| express | `43fca52d28` | 0 |
| flask | `49943b5a94` | 1 |
| golang-crypto | `168022f7de` | 143 |
| nest | `61580e2bd7` | 7 |
| noble-curves | `e7316eb26d` | 7 |
| node-forge | `da92fbd668` | 31 |
| pyca-cryptography | `c7eee4a82e` | 1,865 |
| pycryptodome | `8250ba0b9d` | 631 |
| spring-petclinic | `6b2ad3e46f` | 0 |
| traefik | `ab1ac8cf1e` | 245 |

"True" means the code at the reported line does what the finding says. Test code and fixtures count
as true when they really do it: D-351 keeps algorithm findings at full severity in tests. Key and
certificate rows were checked with `openssl` on copies, recording only type, size and signature hash.

## First run (before the fixes)

Stratified sample: every (repository, rule) group, all rows when 10 or fewer, else 10 evenly spaced.

| Severity | Sampled | True | False | Precision |
|---|---|---|---|---|
| High and critical | 292 | 258 | 34 | **88.4%** (below the 90% bar) |
| Medium | 120 | 92 | 28 | 76.7% |

The false high rows fell into nine classes: a malformed PEM opener shifting a later block's line;
constant IVs leaking across methods and IV buffers filled from a CSPRNG; lookup tables read as uses;
P-192 curve objects in dummy public-number value objects; scrypt's internal one-iteration PBKDF2;
negative tests that expect an exception; minified bundles in the home-made-crypto rules; weak-RNG
rules matching `iv` inside words such as "native"; and a CTR counter block read as ECB. KK0501 and
KK0502 (home-made crypto) scored 0 of 20 at medium: every hit was inside a crypto library's own
implementation, which is the real implementation and not home-made. The fixes exclude vendored,
`dist`, `build` and minified paths; the rule is not otherwise measured on this corpus.

## Second run (after the fixes, commit `6f3dd583`)

1. **No true row lost.** All 258 true rows of the first sample still produce a finding with the same
   rule and path within two lines, none of them only at low confidence.
2. **Old false rows.** 18 of 34 no longer fire. 15 of the remaining 16 are negative tests that now
   report at low confidence and one severity lower (kept, not dropped, by design). One still fires at
   full confidence: KK0255 on `nonce=b""` with a KDF-derived counter in pycryptodome's
   `_openssh.py:128`.
3. **Fresh sample.** 230 high and critical rows drawn at random from the second run (seed 20261202,
   at most 12 per repository and rule), excluding every row triaged in the first run, triaged by a
   reviewer who had not built the scanner. The lead re-checked 8 rows and agreed with all 8.

| Rule | True | False | Precision |
|---|---|---|---|
| KK0110 | 12 | 0 | 100% |
| KK0202 | 12 | 0 | 100% |
| KK0203 | 6 | 0 | 100% |
| KK0205 | 12 | 0 | 100% |
| KK0206 | 11 | 0 | 100% |
| KK0207 | 12 | 0 | 100% |
| KK0213 | 7 | 0 | 100% |
| KK0252 | 24 | 0 | 100% |
| KK0253 | 21 | 0 | 100% |
| KK0257 | 8 | 1 | 88.9% |
| KK0301 | 35 | 0 | 100% |
| KK0303 | 31 | 0 | 100% |
| KK0304 | 38 | 0 | 100% |
| **Total** | **229** | **1** | **99.6%** |

The false row is a P-192 curve object passed to a test's skip guard; the key is generated 15 lines
later in the same function, so the finding is on the wrong line. On a strict reading, 11 more rows
are false: 10 weak ciphers built only inside `supported(only_if=...)` capability probes in
pyca-cryptography's tests, and one constant IV passed to a decrypt call that must refuse any
parameters. Counted that way the sample is 218 of 230, **94.8%**, still above the bar. The
capability-probe shape is on the roadmap as a precision follow-up.

All 230 rows are test code, test vectors or fixtures except four in bc-java's library sources.
The medium sample was not re-triaged; 76.7% is its only measurement.

## Speed

Apple M4 Max, scanner built from this branch, while the repository gate ran alongside:

| Tree | Files | Wall time |
|---|---|---|
| bc-java | 10,501 (1 skipped, too large) | 12.0 s |
| Kryptkeeper (self-scan) | 5,898 | 2.6 s |

## Hub upload

`kryptkeeper-scan code . --upload` against a throwaway local hub with a `code-scanner` key
(role `code-scanner`, scope `code-scan:upload`):
- The Kryptkeeper self-scan uploaded 610 findings (`applied`, default branch).
- A fixture repository holding a private key whose certificate was imported into the hub: the
  committed-key finding was raised to critical and linked to that certificate (`same_key_as`); a
  feature-branch upload was `recorded` and changed no asset.
- The same key returned 403 on `GET /api/v1/code/repositories` and `GET /api/v1/certificates`.
- The guide capture for U-67 ran against that hub. The run found and fixed three defects: a
  prose mention of the ignore marker raising KK0000, the repository page failing `tsc -b`, and the
  key's quantum-vulnerable note also being raised to critical.

## Not run here

- The public GitHub code-scanning upload (SARIF to the Security tab) and the self-hosted Actions run of
  `.github/workflows/code-scan.yml` on our runner. Both need the branch pushed; the public run also
  needs the public sync.
- The scanner container image was published by the public `scan-image` workflow on 2026-12-02 and
  pinned in the CI wrappers at `sha256:a8f5c3b3…9990`; no CI run of the pinned wrappers is recorded here.

## Re-run for 1.7 (W45-08)

Three scanner changes landed after the figures above: `.tsx` files parse with their own grammar,
the deprecated-dependency message names the catalogue's replacement, and KK0402 (no post-quantum
path) is raised only where code calls the library's signatures or key exchange.

**The sixteen-repository corpus was not re-run, and the 99.6% and 94.8% figures are not
re-measured.** The corpus is not on this machine (it needs sixteen full clones, bc-java and traefik
among them, because the record pins short hashes), and the sample is hand-triaged. By construction
none of the changes can move the high and critical sample: KK0401 is medium, KK0402 is info, and
the corpus has almost no `.tsx` (crypto libraries and their tests). The figures above stay the
latest measured ones. A reviewer who has the corpus should rerun it and either confirm or replace
them.

What was measured, on the Kryptkeeper `ui/` tree (355 files), scanner before and after:

| | Degraded files | Findings |
|---|---|---|
| Before (`.tsx` on the TypeScript grammar) | 115, all `.tsx` | 1 (KK0402 on a lock file, library never called) |
| After | 0 | 0 |
