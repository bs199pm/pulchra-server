-- Leave authorization dates unknown for devices enrolled before this migration.
ALTER TABLE devices ADD COLUMN authorized_at bigint;
ALTER TABLE devices ALTER COLUMN authorized_at SET DEFAULT floor(extract(epoch FROM now()))::bigint;
ALTER TABLE devices ADD COLUMN signed_out boolean NOT NULL DEFAULT false;
ALTER TABLE vault_logins ADD COLUMN resume_device bytea;
CREATE TABLE device_activity (
 device_id bytea PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
 label text, platform text, last_used bigint NOT NULL
);
