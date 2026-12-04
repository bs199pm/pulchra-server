ALTER TABLE media_calls ADD COLUMN started_at_unix_ms bigint NOT NULL
    DEFAULT (extract(epoch from clock_timestamp()) * 1000)::bigint
    CHECK (started_at_unix_ms > 0);
