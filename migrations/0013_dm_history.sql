-- A fixed lower bound for this admission. Zero is unrestricted.
ALTER TABLE memberships ADD COLUMN history_start bigint NOT NULL DEFAULT 0
    CHECK (history_start >= 0);
CREATE INDEX dm_object_sequence ON object_versions(scope_id,sequence);
