CREATE TABLE dm_destinations (
 device_id bytea NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
 slot smallint NOT NULL CHECK (slot BETWEEN 0 AND 31),
 generation bigint NOT NULL,
 envelope text NOT NULL,
 request_id bytea UNIQUE,
 PRIMARY KEY (device_id,slot)
);

-- Preserve undelivered requests still present at upgrade, including old offline DMs.
UPDATE conversation_requests r SET expires_at=9223372036854775807
 FROM scopes s WHERE r.scope_id=s.id AND s.kind='direct'
 AND NOT s.archived_direct AND NOT r.completed;
