ALTER TABLE scopes
    ADD COLUMN invite_avatar bytea CHECK (octet_length(invite_avatar) BETWEEN 20 AND 32768),
    ADD COLUMN invite_banner bytea CHECK (octet_length(invite_banner) BETWEEN 20 AND 32768);

CREATE FUNCTION invalidate_invite_artwork() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF COALESCE(NEW.icon_still_id, NEW.icon_id) IS DISTINCT FROM COALESCE(OLD.icon_still_id, OLD.icon_id) THEN
        NEW.invite_avatar := NULL;
    END IF;
    IF COALESCE(NEW.banner_still_id, NEW.banner_id) IS DISTINCT FROM COALESCE(OLD.banner_still_id, OLD.banner_id) THEN
        NEW.invite_banner := NULL;
    END IF;
    RETURN NEW;
END;
$$;
CREATE TRIGGER invalidate_invite_artwork BEFORE UPDATE OF icon_id, icon_still_id, banner_id, banner_still_id ON scopes
    FOR EACH ROW EXECUTE FUNCTION invalidate_invite_artwork();
