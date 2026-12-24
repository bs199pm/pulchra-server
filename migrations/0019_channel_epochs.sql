-- One boundary per eligible channel rotation. No device fan-out or secret material.
CREATE TABLE channel_epochs (
    channel_id bytea NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    key_epoch bigint NOT NULL CHECK (key_epoch > 1),
    parent_epoch bigint NOT NULL CHECK (parent_epoch > 1),
    removal_sequence bigint NOT NULL CHECK (removal_sequence > 0),
    boundary bigint NOT NULL CHECK (boundary >= 1),
    revision bigint NOT NULL CHECK (revision > 1),
    PRIMARY KEY (channel_id, key_epoch)
);
CREATE FUNCTION has_channel_package(child bytea, recipient bytea, wanted bigint)
RETURNS boolean LANGUAGE sql STABLE AS $$
    SELECT EXISTS (SELECT 1 FROM recipient_packages p
        WHERE p.scope_id=child AND p.device_id=recipient AND p.key_epoch=wanted)
    OR EXISTS (SELECT 1 FROM channel_epochs c
        JOIN scopes s ON s.id=c.channel_id
        JOIN recipient_packages p ON p.scope_id=s.parent_id AND p.key_epoch=c.parent_epoch
        WHERE c.channel_id=child AND c.key_epoch=wanted AND p.device_id=recipient);
$$;

CREATE TABLE community_destinations (
    scope_id bytea NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    device_id bytea NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
    epoch bigint NOT NULL CHECK (epoch>0),
    record bytea NOT NULL, ed bytea NOT NULL, ml bytea NOT NULL,
    PRIMARY KEY(scope_id,device_id)
);
