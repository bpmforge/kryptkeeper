-- W42-11 (D-346) (PostgreSQL): the crypto inventory takes in code scans. A repository is a source
-- (provider 'repository', no credential, no schedule), each usage or finding in code is an asset of
-- kind 'code_usage', and a committed key that matches a certificate is linked with 'same_key_as'.
-- Depends on: 000389, 000390, 000391
-- Rollback pair: 000393_code_usage_kinds.down.sql

BEGIN;

ALTER TABLE crypto_sources DROP CONSTRAINT IF EXISTS crypto_sources_provider_check;
ALTER TABLE crypto_sources ADD CONSTRAINT crypto_sources_provider_check
    CHECK (provider IN ('aws', 'azure', 'gcp', 'repository'));

ALTER TABLE crypto_assets DROP CONSTRAINT IF EXISTS crypto_assets_kind_check;
ALTER TABLE crypto_assets ADD CONSTRAINT crypto_assets_kind_check
    CHECK (kind IN ('key', 'secret', 'protected_resource', 'code_usage'));

ALTER TABLE crypto_asset_relations DROP CONSTRAINT IF EXISTS crypto_asset_relations_relation_check;
ALTER TABLE crypto_asset_relations ADD CONSTRAINT crypto_asset_relations_relation_check
    CHECK (relation IN ('protects', 'wraps', 'stored_in', 'used_by', 'same_key_as'));

COMMIT;
