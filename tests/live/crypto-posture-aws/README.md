# Live crypto-posture case on AWS's emulator (W41-13)

`bash tests/live/crypto-posture-aws/run.sh` on the emulator box (the Surface). Never in PR CI.

It starts `aws-emulator` (tests/live/lib/aws-emulator.sh), creates one resource per service with the real
AWS SDK, builds and starts a hub from this checkout, connects the emulator as a source through the hub API
(`POST /api/v1/crypto/sources` with a stored credential and `endpoint_url`) and checks:

- every service in the design table is inventoried with its encryption state (KMS, S3, EBS, RDS, DynamoDB,
  Secrets Manager, SQS, SNS, EFS), and the CMK shows all eight protected resources on its detail
- the findings the emulator can produce (`key.rotation_disabled`, `resource.unencrypted`)
- a rerun adds 0 assets and keeps `first_seen_at`
- a deleted bucket is retired after the next complete refresh
- a refused service (EFS, through a TLS proxy the test runs) makes the refresh `partial` and retires nothing,
  including a topic deleted in the meantime; the next complete refresh retires it
- no request names a host other than the configured endpoint (the SQS queue URLs carry a public hostname)

Safety: the test refuses to run unless `AWS_ENDPOINT_URL` is `https://` on loopback **and** answers
`/__admin/health`; the hub gets only the emulator CA (`SSL_CERT_FILE`), the emulator host in
`KRYPTKEEPER_CRYPTO_SOURCE_ENDPOINT_ALLOW`, and no AWS environment, so it cannot reach a real account.

## Not provable on the emulator (covered by unit fixtures in internal/cryptoinventory/aws)
1. `GetEbsDefaultKmsKeyId` answers 501.
2. A default-encrypted EBS volume has no `KmsKeyId`.
3. `GetKeyRotationStatus` succeeds on an asymmetric key (real AWS refuses; the collector never asks).
4. `LastRotatedDate` is set on a rotation that never finished (a stuck rotation is read from version stages).

Results: `docs/release/LIVE_RESULTS_CRYPTO_POSTURE_AWS_v1.3.md`. A real AWS account run is a ROADMAP row
("Needs an account").
