-- Historical foreign keys follow the rename. A signing identity carries only
-- the public verification keys needed by signed history, never a login name.
ALTER TABLE accounts RENAME TO signing_identities;
CREATE TABLE account_registrations (
    id bytea PRIMARY KEY REFERENCES signing_identities(id),
    username text NOT NULL UNIQUE CHECK (username ~ '^[a-z0-9_]{3,32}$'),
    registered_at_unix_ms bigint CHECK (registered_at_unix_ms BETWEEN 1 AND 9007199254740991),
    active boolean NOT NULL DEFAULT true
);
INSERT INTO account_registrations
    SELECT id, username, registered_at_unix_ms, active FROM signing_identities;
DROP TRIGGER inbox_account_visibility ON signing_identities;
CREATE TRIGGER inbox_account_visibility AFTER UPDATE OF active ON account_registrations
    FOR EACH ROW WHEN (NEW.active IS DISTINCT FROM OLD.active)
    EXECUTE FUNCTION wake_inbox_authority();
ALTER TABLE signing_identities DROP COLUMN username,
    DROP COLUMN registered_at_unix_ms, DROP COLUMN active;

-- Authentication and directory reads require a registration. The last device
-- being revoked can disable login without deleting the registration.
CREATE VIEW accounts AS
    SELECT r.id, r.username, k.root_ed, k.root_ml, r.active, r.registered_at_unix_ms
    FROM account_registrations r JOIN signing_identities k ON k.id = r.id;

-- Exact retries after a lost response need just the request digest and revision.
ALTER TABLE account_tombstones DROP COLUMN operation_id, DROP COLUMN record,
    DROP COLUMN ed_signature, DROP COLUMN ml_signature,
    DROP COLUMN root_ed_signature, DROP COLUMN root_ml_signature;

CREATE FUNCTION erase_registration(deleted_id bytea) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM account_tombstones WHERE identity_id = deleted_id) THEN
        RAISE EXCEPTION 'Missing account deletion receipt';
    END IF;
    DELETE FROM profiles WHERE identity_id = deleted_id;
    DELETE FROM profile_receipts WHERE identity_id = deleted_id;
    DELETE FROM profile_contributions WHERE identity_id = deleted_id;
    DELETE FROM social_events WHERE actor = deleted_id OR target = deleted_id;
    DELETE FROM social_pairs WHERE low_id = deleted_id OR high_id = deleted_id;
    DELETE FROM conversation_requests WHERE sender_identity = deleted_id OR recipient_identity = deleted_id;
    DELETE FROM device_events WHERE identity_id = deleted_id;
    DELETE FROM account_control WHERE identity_id = deleted_id;

    -- Retire only the user's profile chat and posts. Community and DM history
    -- stays under the original signing identity, independent of username reuse.
    UPDATE scopes SET deleted = true, metadata = NULL
        WHERE owner_identity = deleted_id AND kind IN ('profile','post');
    UPDATE content_objects o SET public_post_copy = NULL, public_post_sequence = NULL
        FROM scopes s WHERE o.scope_id = s.id AND s.owner_identity = deleted_id
        AND s.kind = 'post' AND o.public_post_copy IS NOT NULL;
    UPDATE blob_references r SET active = false FROM blobs b JOIN scopes s ON s.id = b.scope_id
        WHERE r.blob_id = b.id AND s.owner_identity = deleted_id AND s.kind IN ('profile','post');
    UPDATE blobs b SET state = 'deleted', source_sequence = NULL FROM scopes s
        WHERE b.scope_id = s.id AND s.owner_identity = deleted_id AND s.kind IN ('profile','post');
    DELETE FROM account_registrations WHERE id = deleted_id;
END;
$$;

-- Only explicit, completed account deletions qualify for retroactive cleanup.
SELECT erase_registration(identity_id) FROM account_tombstones;
