-- Only password protocol records and client-encrypted backup material.
CREATE TABLE vault_setup (singleton boolean PRIMARY KEY CHECK(singleton), setup bytea NOT NULL);
CREATE TABLE account_vaults (
 identity_id bytea PRIMARY KEY REFERENCES account_registrations(id) ON DELETE CASCADE,
 generation bytea NOT NULL UNIQUE CHECK(octet_length(generation)=32),
 registration bytea NOT NULL, ciphertext bytea NOT NULL, catalog bytea NOT NULL, wrapped bytea,
 otp bytea CHECK(octet_length(otp)=60), last_step bigint,
 revision bigint NOT NULL DEFAULT 1
);
-- A public request id is never sufficient to collect an approval.
CREATE TABLE vault_logins (
 id bytea PRIMARY KEY, ticket_hash bytea NOT NULL UNIQUE,
 generation bytea NOT NULL REFERENCES account_vaults(generation) ON DELETE CASCADE,
 expires bigint NOT NULL, exchange bytea, destination bytea, approval bytea,
 change_device bytea REFERENCES devices(id), approved_by bytea REFERENCES devices(id), consumed boolean NOT NULL DEFAULT false
);
CREATE INDEX vault_logins_generation ON vault_logins(generation);
CREATE INDEX vault_logins_expiry ON vault_logins(expires);
