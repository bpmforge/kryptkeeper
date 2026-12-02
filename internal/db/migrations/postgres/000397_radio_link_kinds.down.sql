-- Rollback pair of 000397 (PostgreSQL). Rows that use the wider CHECKs go first: the narrower ones
-- cannot hold them. Relations touching a removed radio asset go with it.

BEGIN;

DELETE FROM crypto_asset_relations WHERE relation = 'paired_with';
DELETE FROM crypto_asset_relations
    WHERE (from_type = 'crypto_asset' AND from_id IN (SELECT id FROM crypto_assets WHERE kind = 'radio_link'))
       OR (to_type = 'crypto_asset' AND to_id IN (SELECT id FROM crypto_assets WHERE kind = 'radio_link'));
DELETE FROM crypto_assets WHERE kind = 'radio_link';
DELETE FROM crypto_assets WHERE source_id IN (SELECT id FROM crypto_sources WHERE provider = 'host');
DELETE FROM crypto_sources WHERE provider = 'host';

ALTER TABLE crypto_policies DROP COLUMN IF EXISTS bt_stale_bond_days;
ALTER TABLE crypto_policies DROP COLUMN IF EXISTS bt_require_sc_only;
ALTER TABLE crypto_policies DROP COLUMN IF EXISTS bt_min_le_key_bytes;

ALTER TABLE crypto_asset_relations DROP CONSTRAINT IF EXISTS crypto_asset_relations_relation_check;
ALTER TABLE crypto_asset_relations ADD CONSTRAINT crypto_asset_relations_relation_check
    CHECK (relation IN ('protects', 'wraps', 'stored_in', 'used_by', 'same_key_as'));

ALTER TABLE crypto_assets DROP CONSTRAINT IF EXISTS crypto_assets_kind_check;
ALTER TABLE crypto_assets ADD CONSTRAINT crypto_assets_kind_check
    CHECK (kind IN ('key', 'secret', 'protected_resource', 'code_usage'));

ALTER TABLE crypto_sources DROP CONSTRAINT IF EXISTS crypto_sources_provider_check;
ALTER TABLE crypto_sources ADD CONSTRAINT crypto_sources_provider_check
    CHECK (provider IN ('aws', 'azure', 'gcp', 'repository'));

COMMIT;
