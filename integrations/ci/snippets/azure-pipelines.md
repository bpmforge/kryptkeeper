# Azure Pipelines

Needs Docker on the agent (Microsoft-hosted `ubuntu-latest` has it). Create a secret pipeline
variable `KRYPTKEEPER_SCAN_API_KEY` (lock icon, "Keep this value secret") or a variable group.
Secret variables are not exposed to scripts automatically: map it in `env:`.

```yaml
trigger: [main]
pool:
  vmImage: ubuntu-latest
variables:
  KK_IMAGE: ghcr.io/bpmforge/kryptkeeper-scan@sha256:c401d4d3567879e6bb34e1a39e4d9134febd284b68d77b728c9773c9b275b450   # pin @sha256:... in your copy
steps:
  - checkout: self
  - bash: |
      mkdir -m 0777 "$(Build.ArtifactStagingDirectory)/kk"
      docker run --rm --read-only --tmpfs /tmp \
        -v "$BUILD_SOURCESDIRECTORY:/src:ro" -v "$BUILD_ARTIFACTSTAGINGDIRECTORY/kk:/out" \
        -e KRYPTKEEPER_SCAN_API_KEY \
        "$KK_IMAGE" code /src --format sarif,cbom,text --output-dir /out --fail-on high \
        --upload --hub https://kryptkeeper.example.com \
        --repo-url "$BUILD_REPOSITORY_URI" --commit "$BUILD_SOURCEVERSION" --ref "$BUILD_SOURCEBRANCH" \
        --default-branch main
    displayName: Kryptkeeper code scan
    env:
      KRYPTKEEPER_SCAN_API_KEY: $(KRYPTKEEPER_SCAN_API_KEY)
  - publish: $(Build.ArtifactStagingDirectory)/kk
    artifact: kryptkeeper-scan
    condition: always()
```

Remove `-e KRYPTKEEPER_SCAN_API_KEY`, the `env:` block and the `--upload ...` lines to scan
without uploading. The step fails on exit 1 (new findings) or 2 (scan error); the artifact is
published either way.

Docs:
- https://learn.microsoft.com/en-us/azure/devops/pipelines/process/set-secret-variables
- https://learn.microsoft.com/en-us/azure/devops/pipelines/artifacts/pipeline-artifacts
