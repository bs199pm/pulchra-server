ALTER TABLE content_objects ADD COLUMN public_post_copy bytea;
ALTER TABLE content_objects ADD COLUMN public_post_sequence bigint;

-- A superseded or deleted version no longer needs a published representation.
CREATE FUNCTION discard_superseded_public_post_copy() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    NEW.public_post_copy := NULL;
    NEW.public_post_sequence := NULL;
    RETURN NEW;
END;
$$;
CREATE TRIGGER discard_superseded_public_post_copy
BEFORE UPDATE OF current_sequence, deleted ON content_objects
FOR EACH ROW WHEN (NEW.current_sequence <> OLD.current_sequence OR NEW.deleted)
EXECUTE FUNCTION discard_superseded_public_post_copy();
