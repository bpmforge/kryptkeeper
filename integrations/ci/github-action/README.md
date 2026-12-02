# Kryptkeeper code scan (GitHub and Forgejo-compatible Actions)

Runs the `kryptkeeper-scan` container over a checkout, writes a SARIF report and a CycloneDX CBOM,
and fails the job on new findings at or above `fail-on`. The container is mounted read-only, runs
as your runner's user and opens no network connection unless `upload` is true.

## GitHub

```yaml
name: crypto-scan
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # lets the action upload SARIF to code scanning
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@<full commit sha> # v4
      - uses: bpmforge/kryptkeeper/integrations/ci/github-action@<tag or commit sha>
        with:
          fail-on: high
```

Findings appear under Security, Code scanning. The SARIF and the CBOM paths are the `sarif` and
`cbom` outputs; `exit-code` is 0 (clean), 1 (new findings at or above `fail-on`) or 2 (usage or
scan error, which is never treated as a pass).

## Forgejo and other self-hosted Actions servers

Same workflow, without `permissions:`. These servers have no code scanning, so the action keeps
the SARIF and CBOM as a workflow artifact named `kryptkeeper-scan` instead (it uses
`actions/upload-artifact` v3, because v4 and later refuse to run on a server other than
github.com). A failed artifact upload does not fail the job. The same applies to GitHub
Enterprise Server: use the artifact, or upload the `sarif` output yourself.

## Baseline and config

Commit `.kryptkeeper-scan-baseline.json` (create it locally with
`kryptkeeper-scan code . --update-baseline`) and the job fails only on findings that are not in it.
Both it and `.kryptkeeper-scan.yaml` are found automatically at the scan root; use the `baseline`
and `config` inputs for other locations.

## Upload to a hub

1. In the Kryptkeeper console, create an API key with role `code-scanner` and scope
   `code-scan:upload`. The value is shown once.
2. Store it as a repository or organisation secret, for example `KRYPTKEEPER_SCAN_API_KEY`.
3. Hand it to the action through `env:` on the step, never through `with:`:

```yaml
      - uses: bpmforge/kryptkeeper/integrations/ci/github-action@<tag or commit sha>
        env:
          KRYPTKEEPER_SCAN_API_KEY: ${{ secrets.KRYPTKEEPER_SCAN_API_KEY }}
        with:
          upload: "true"
          hub-url: https://kryptkeeper.example.com
```

The key reaches the container by name (`-e KRYPTKEEPER_SCAN_API_KEY`), so it is on no command
line and in no log. Secrets are not available to workflows triggered by pull requests from forks;
the scan still runs there, without upload.

## Image pin

`image` defaults to the published image and is rewritten to `@sha256:<digest>` when a release is
cut. Pin your own copy by passing `image: ghcr.io/bpmforge/kryptkeeper-scan@sha256:<digest>`.
Pin the action itself by commit SHA too.
