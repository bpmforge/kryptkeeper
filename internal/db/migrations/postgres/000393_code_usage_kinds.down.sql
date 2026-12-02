-- Rollback pair of 000393 (PostgreSQL). Rows that use the wider CHECKs go first: the narrower ones
-- cannot hold them. Relations touching a removed code asset go with it.

BEGIN;

DELETE FROM crypto_asset_relations WHERE relation = 'same_key_as';
DELETE FROM crypto_asset_relations
    WHERE (from_type = 'crypto_asset' AND from_id IN (SELECT id FROM crypto_assets WHERE kind = 'code_usage'))
       OR (to_type = 'crypto_asset' AND to_id IN (SELECT id FROM crypto_assets WHERE kind = 'code_usage'));
DELETE FROM crypto_assets WHERE kind = 'code_usage';
DELETE FROM crypto_assets WHERE source_id IN (SELECT id FROM crypto_sources WHERE provider = 'repository');
DELETE FROM crypto_sources WHERE provider = 'repository';

ALTER TABLE crypto_asset_relations DROP CONSTRAINT IF EXISTS crypto_asset_relations_relation_check;
ALTER TABLE crypto_asset_relations ADD CONSTRAINT crypto_asset_relations_relation_check
    CHECK (relation IN ('protects', 'wraps', 'stored_in', 'used_by'));

ALTER TABLE crypto_assets DROP CONSTRAINT IF EXISTS crypto_assets_kind_check;
ALTER TABLE crypto_assets ADD CONSTRAINT crypto_assets_kind_check
    CHECK (kind IN ('key', 'secret', 'protected_resource'));

ALTER TABLE crypto_sources DROP CONSTRAINT IF EXISTS crypto_sources_provider_check;
ALTER TABLE crypto_sources ADD CONSTRAINT crypto_sources_provider_check
    CHECK (provider IN ('aws', 'azure', 'gcp'));

COMMIT;
