# Bitbucket Pipelines

Add a secured repository variable `KRYPTKEEPER_SCAN_API_KEY` (Repository settings, Pipelines,
Repository variables, tick "Secured"). Secured variables are masked in logs. The build runs the
scanner container through the Docker service.

```yaml
image: atlassian/default-image:4

pipelines:
  default:
    - step:
        name: Kryptkeeper code scan
        services:
          - docker
        script:
          - export KK_IMAGE=ghcr.io/bpmforge/kryptkeeper-scan@sha256:2be666222877f8533b64e8cbb9cf0c17530b44e7c9f9bcdbe26b29885453f386   # pin @sha256:... in your copy
          - mkdir -m 0777 kk-out
          - >-
            docker run --rm --read-only --tmpfs /tmp
            -v "$BITBUCKET_CLONE_DIR:/src:ro" -v "$BITBUCKET_CLONE_DIR/kk-out:/out"
            -e KRYPTKEEPER_SCAN_API_KEY
            "$KK_IMAGE" code /src --format sarif,cbom,text --output-dir /out --fail-on high
            --upload --hub https://kryptkeeper.example.com
            --repo-url "$BITBUCKET_GIT_HTTP_ORIGIN" --commit "$BITBUCKET_COMMIT"
            --ref "$BITBUCKET_BRANCH" --default-branch main
        artifacts:
          upload:
            - name: kryptkeeper-scan
              type: shared
              paths:
                - "kk-out/**"
              capture-on: always
```

Drop `-e KRYPTKEEPER_SCAN_API_KEY` and the `--upload ...` lines to scan without uploading. The
step fails on exit 1 (new findings) or 2 (scan error). `capture-on: always` saves the reports of a failed step too.

Docs:
- https://support.atlassian.com/bitbucket-cloud/docs/run-docker-commands-in-bitbucket-pipelines/
- https://support.atlassian.com/bitbucket-cloud/docs/use-docker-images-as-build-environments/
- https://support.atlassian.com/bitbucket-cloud/docs/use-artifacts-in-steps/
