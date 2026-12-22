-- A message has one policy, even when its gallery contains multiple files.
CREATE TABLE message_lifetimes (
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    expires_at_ms bigint,
    purged boolean NOT NULL DEFAULT false,
    gallery_ms bigint CHECK (gallery_ms >= 30000),
    PRIMARY KEY (scope_id, object_id),
    FOREIGN KEY (scope_id, object_id) REFERENCES content_objects ON DELETE CASCADE,
    CHECK (expires_at_ms IS NOT NULL OR gallery_ms IS NOT NULL)
);
CREATE INDEX message_expiration_queue ON message_lifetimes(expires_at_ms)
    WHERE expires_at_ms IS NOT NULL AND NOT purged;

-- Committed before publication. Until bound to its message a protected blob
-- has no readers, including clients that discover its id via the event log.
CREATE TABLE protected_attachments (
    blob_id bytea PRIMARY KEY REFERENCES blobs ON DELETE CASCADE,
    scope_id bytea NOT NULL REFERENCES scopes ON DELETE CASCADE,
    object_id bytea,
    FOREIGN KEY (scope_id, object_id) REFERENCES message_lifetimes
);
CREATE INDEX protected_gallery ON protected_attachments(scope_id,object_id);

-- Only the recipient identity participates in uniqueness. A device and an
-- individual opening attempt own the reservation, never a second allowance.
CREATE TABLE gallery_sessions (
    scope_id bytea NOT NULL,
    object_id bytea NOT NULL,
    recipient bytea NOT NULL REFERENCES account_registrations ON DELETE CASCADE,
    device_id bytea NOT NULL REFERENCES devices,
    attempt uuid NOT NULL,
    reserved_until_ms bigint NOT NULL,
    deadline_ms bigint,
    closed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (scope_id, object_id, recipient),
    FOREIGN KEY (scope_id, object_id) REFERENCES message_lifetimes ON DELETE CASCADE,
    CHECK (NOT closed OR deadline_ms IS NOT NULL)
);

-- Authorization and scope visibility are checked by the caller in this
-- transaction. A lost first response can retry start without resetting time.
CREATE FUNCTION gallery_transition(
    s bytea, o bytea, recipient_id bytea, device bytea, opening uuid, action text
) RETURNS TABLE (server_ms bigint, until_ms bigint, started boolean)
LANGUAGE plpgsql AS $$
DECLARE
    policy message_lifetimes%ROWTYPE;
    session gallery_sessions%ROWTYPE;
BEGIN
    SELECT * INTO policy FROM message_lifetimes
        WHERE scope_id=s AND object_id=o AND gallery_ms IS NOT NULL FOR SHARE;
    IF NOT FOUND OR policy.expires_at_ms <= floor(extract(epoch FROM clock_timestamp())*1000) THEN RETURN; END IF;
    IF action='reserve' THEN
        INSERT INTO gallery_sessions(scope_id,object_id,recipient,device_id,attempt,reserved_until_ms)
        VALUES(s,o,recipient_id,device,opening,0) ON CONFLICT DO NOTHING;
    END IF;
    SELECT * INTO session FROM gallery_sessions
        WHERE scope_id=s AND object_id=o AND recipient=recipient_id FOR UPDATE;
    IF NOT FOUND OR session.closed THEN RETURN; END IF;
    server_ms := floor(extract(epoch FROM clock_timestamp())*1000)::bigint;
    IF policy.expires_at_ms <= server_ms THEN RETURN; END IF;
    IF action='reserve' AND session.deadline_ms IS NULL AND session.reserved_until_ms <= server_ms THEN
        session.device_id := device;
        session.attempt := opening;
        session.reserved_until_ms := least(server_ms + 60000, policy.expires_at_ms);
        UPDATE gallery_sessions SET device_id=device,attempt=opening,reserved_until_ms=session.reserved_until_ms
            WHERE scope_id=s AND object_id=o AND recipient=recipient_id;
    END IF;
    IF session.device_id<>device OR session.attempt<>opening THEN RETURN; END IF;
    IF coalesce(session.deadline_ms, session.reserved_until_ms) <= server_ms THEN RETURN; END IF;
    IF action='start' AND session.deadline_ms IS NULL THEN
        session.deadline_ms := least(server_ms + policy.gallery_ms, policy.expires_at_ms);
        UPDATE gallery_sessions SET deadline_ms=session.deadline_ms
            WHERE scope_id=s AND object_id=o AND recipient=recipient_id;
    ELSIF action='close' THEN
        IF session.deadline_ms IS NULL THEN
            DELETE FROM gallery_sessions WHERE scope_id=s AND object_id=o AND recipient=recipient_id;
        ELSE
            UPDATE gallery_sessions SET closed=true WHERE scope_id=s AND object_id=o AND recipient=recipient_id;
        END IF;
    ELSIF action NOT IN ('reserve','start','status') THEN RETURN;
    END IF;
    until_ms := CASE WHEN action='close' THEN server_ms ELSE coalesce(session.deadline_ms,session.reserved_until_ms) END;
    started := session.deadline_ms IS NOT NULL;
    RETURN NEXT;
END $$;
