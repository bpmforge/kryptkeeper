-- W43-04 (D-352, D-354) (PostgreSQL): the crypto inventory takes in Bluetooth bond posture. An agent's
-- host is a source (provider 'host', no credential, no schedule), each adapter and bond is an asset of
-- kind 'radio_link', and a bond is linked to its adapter with 'paired_with'. The tenant crypto policy
-- gains the three Bluetooth minimums.
-- Depends on: 000393, 000395
-- Rollback pair: 000397_radio_link_kinds.down.sql

BEGIN;

ALTER TABLE crypto_sources DROP CONSTRAINT IF EXISTS crypto_sources_provider_check;
ALTER TABLE crypto_sources ADD CONSTRAINT crypto_sources_provider_check
    CHECK (provider IN ('aws', 'azure', 'gcp', 'repository', 'host'));

ALTER TABLE crypto_assets DROP CONSTRAINT IF EXISTS crypto_assets_kind_check;
ALTER TABLE crypto_assets ADD CONSTRAINT crypto_assets_kind_check
    CHECK (kind IN ('key', 'secret', 'protected_resource', 'code_usage', 'radio_link'));

ALTER TABLE crypto_asset_relations DROP CONSTRAINT IF EXISTS crypto_asset_relations_relation_check;
ALTER TABLE crypto_asset_relations ADD CONSTRAINT crypto_asset_relations_relation_check
    CHECK (relation IN ('protects', 'wraps', 'stored_in', 'used_by', 'same_key_as', 'paired_with'));

ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS bt_min_le_key_bytes INTEGER NOT NULL DEFAULT 16;
ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS bt_require_sc_only BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE crypto_policies ADD COLUMN IF NOT EXISTS bt_stale_bond_days INTEGER NOT NULL DEFAULT 365;

COMMIT;
