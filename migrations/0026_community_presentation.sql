-- One opaque owner-signed bootstrap per community, independent of member count.
CREATE TABLE community_presentation (
    scope_id bytea PRIMARY KEY REFERENCES scopes(id) ON DELETE CASCADE,
    epoch bigint NOT NULL CHECK (epoch > 1),
    record bytea NOT NULL CHECK (octet_length(record) <= 65536),
    ed bytea NOT NULL,
    ml bytea NOT NULL
);
