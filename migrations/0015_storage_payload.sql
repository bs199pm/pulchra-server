-- Nullable because historical measurements cannot be split retroactively.
ALTER TABLE community_storage_daily ADD COLUMN payload_bytes bigint
    CHECK (payload_bytes BETWEEN 0 AND bytes);
