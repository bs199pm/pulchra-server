CREATE TABLE channel_voice_history (
    ordinal bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    scope_id bytea NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    call_id bytea NOT NULL UNIQUE,
    starter bytea NOT NULL,
    started_ms bigint NOT NULL,
    -- The last live device lease is the end time if every client disappears.
    ends_ms bigint NOT NULL
);
CREATE INDEX channel_voice_history_page ON channel_voice_history(scope_id, ordinal DESC);

CREATE FUNCTION notify_channel_voice_history() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'INSERT' OR NEW.ends_ms <= (extract(epoch FROM clock_timestamp())*1000)::bigint THEN
        PERFORM pg_notify('pulchra_scope_change', encode(NEW.scope_id,'hex'));
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER notify_channel_voice_history AFTER INSERT OR UPDATE OF ends_ms ON channel_voice_history
FOR EACH ROW EXECUTE FUNCTION notify_channel_voice_history();

-- A channel can be tombstoned without deleting its scopes row.
CREATE FUNCTION clean_channel_voice_history() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE days integer := LEAST(NEW.retention_days, OLD.retention_days);
BEGIN
    IF NEW.deleted THEN
        DELETE FROM channel_voice_history WHERE scope_id=NEW.id;
    ELSIF days IS NOT NULL THEN
        DELETE FROM channel_voice_history WHERE scope_id=NEW.id AND
            ends_ms < (extract(epoch FROM clock_timestamp())*1000)::bigint-days::bigint*86400000;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER clean_channel_voice_history AFTER UPDATE OF deleted, retention_days ON scopes
FOR EACH ROW WHEN (OLD.deleted IS DISTINCT FROM NEW.deleted OR OLD.retention_days IS DISTINCT FROM NEW.retention_days)
EXECUTE FUNCTION clean_channel_voice_history();
