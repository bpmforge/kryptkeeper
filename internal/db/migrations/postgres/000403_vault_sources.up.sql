-- W44-11 (D-366) (PostgreSQL): the crypto inventory takes in HashiCorp Vault and OpenBao posture. A
-- Vault or OpenBao server is a source with provider 'vault' (endpoint_url, credential_ref and scope
-- are the existing columns); its server, KV v2 secrets and transit keys are assets of the existing
-- kinds, so only the provider CHECK widens.
-- Depends on: 000397
-- Rollback pair: 000403_vault_sources.down.sql

BEGIN;

ALTER TABLE crypto_sources DROP CONSTRAINT IF EXISTS crypto_sources_provider_check;
ALTER TABLE crypto_sources ADD CONSTRAINT crypto_sources_provider_check
    CHECK (provider IN ('aws', 'azure', 'gcp', 'repository', 'host', 'vault'));

COMMIT;
