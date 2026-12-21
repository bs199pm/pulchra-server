-- One observation per UTC day. A timeout records a gap, never zero bytes.
CREATE TABLE community_storage_daily (
    community bytea NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    day bigint NOT NULL,
    bytes bigint CHECK (bytes >= 0),
    PRIMARY KEY (community, day)
);
