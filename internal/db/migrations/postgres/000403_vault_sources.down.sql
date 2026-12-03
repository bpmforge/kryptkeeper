-- Rollback pair of 000403 (PostgreSQL). Vault sources and what they collected go first: the narrower
-- CHECK cannot hold them. Relations of a removed asset go with it.

BEGIN;

DELETE FROM crypto_asset_relations WHERE source_id IN (SELECT id FROM crypto_sources WHERE provider = 'vault');
DELETE FROM crypto_assets WHERE source_id IN (SELECT id FROM crypto_sources WHERE provider = 'vault');
DELETE FROM crypto_sources WHERE provider = 'vault';

ALTER TABLE crypto_sources DROP CONSTRAINT IF EXISTS crypto_sources_provider_check;
ALTER TABLE crypto_sources ADD CONSTRAINT crypto_sources_provider_check
    CHECK (provider IN ('aws', 'azure', 'gcp', 'repository', 'host'));

COMMIT;
