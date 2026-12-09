# Jenkins

Needs Docker on the agent. The key lives in the Jenkins credential store as a "Secret text"
credential (id `kryptkeeper-scan-key`) and is bound only around the scan.

```groovy
pipeline {
  agent any
  environment {
    KK_IMAGE = 'ghcr.io/bpmforge/kryptkeeper-scan@sha256:c401d4d3567879e6bb34e1a39e4d9134febd284b68d77b728c9773c9b275b450' // pin @sha256:... in your copy
  }
  stages {
    stage('Crypto scan') {
      steps {
        sh 'rm -rf kk-out && mkdir -m 0777 kk-out'
        withCredentials([string(credentialsId: 'kryptkeeper-scan-key', variable: 'KRYPTKEEPER_SCAN_API_KEY')]) {
          // Single-quoted: Groovy does not interpolate the secret; the shell reads it from the environment.
          sh '''
            set +x
            docker run --rm --read-only --tmpfs /tmp \
              -v "$WORKSPACE:/src:ro" -v "$WORKSPACE/kk-out:/out" \
              -e KRYPTKEEPER_SCAN_API_KEY \
              "$KK_IMAGE" code /src --format sarif,cbom,text --output-dir /out --fail-on high \
              --upload --hub https://kryptkeeper.example.com \
              --repo-url "$GIT_URL" --commit "$GIT_COMMIT" --ref "$GIT_BRANCH" --default-branch main
          '''
        }
      }
    }
  }
  post {
    always { archiveArtifacts artifacts: 'kk-out/kryptkeeper-scan.*', allowEmptyArchive: true }
  }
}
```

Drop the `withCredentials` block and the `--upload ...` lines to scan without uploading. A non-zero
exit (1 new findings, 2 scan error) fails the stage; `post` still archives the reports.
`GIT_BRANCH` can read `origin/main`; pass the plain branch name if your hub should mark the
default branch.

Docs: https://www.jenkins.io/doc/pipeline/steps/credentials-binding/
