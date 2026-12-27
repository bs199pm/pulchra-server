-- A signed channel creation may reference one independent private audience.
-- No key material, membership copies or backfill.
ALTER TABLE scopes ADD COLUMN mls_group boolean NOT NULL DEFAULT false,
  ADD CONSTRAINT private_mls_group CHECK (NOT mls_group OR
    (kind='community' AND private AND parent_id IS NOT NULL AND community_channel_key IS NULL)),
  ADD COLUMN mls_source bytea REFERENCES scopes(id),
  ADD CONSTRAINT channel_mls_source CHECK (mls_source IS NULL OR
    (kind='community' AND private AND parent_id IS NOT NULL AND id<>mls_source
     AND community_channel_key IS NULL));
CREATE INDEX channel_mls_source_idx ON scopes(mls_source) WHERE mls_source IS NOT NULL;
CREATE INDEX channel_view_roles_idx ON channel_overwrites(subject_id,scope_id)
  WHERE subject_kind=1 AND ((allow_bits | deny_bits) & 1)=1;

-- Category admission is recorded once on the shared audience. Each child
-- still selects its own history window, including after a later regrant.
CREATE OR REPLACE FUNCTION channel_history_start(child bytea, person bytea) RETURNS bigint LANGUAGE sql STABLE AS $$
 SELECT CASE WHEN s.history_days IS NULL THEN 0 ELSE coalesce((
   SELECT ev.sequence FROM events ev WHERE ev.scope_id=s.id
    AND ev.accepted_at_ms >= ceil(extract(epoch FROM greatest(m.joined_at,a.since_at,g.since_at))*1000)::bigint
                              - s.history_days::bigint*86400000
   ORDER BY ev.accepted_at_ms, ev.sequence LIMIT 1),s.committed_sequence+1) END
 FROM scopes s JOIN memberships m ON m.scope_id=s.parent_id AND m.identity_id=person
 LEFT JOIN channel_access_since a ON a.channel=s.id AND a.identity_id=person
 LEFT JOIN channel_access_since g ON g.channel=s.mls_source AND g.identity_id=person
 WHERE s.id=child AND s.kind='community'
$$;
