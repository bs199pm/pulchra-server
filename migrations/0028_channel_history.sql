-- NULL = all retained messages, 0 = from access, positive = days before access.
ALTER TABLE scopes ADD COLUMN history_days integer CHECK (history_days BETWEEN 0 AND 36500);
CREATE INDEX events_history_time ON events(scope_id,accepted_at_ms,sequence);
CREATE TABLE channel_access_since (
    channel bytea NOT NULL REFERENCES scopes(id) ON DELETE CASCADE,
    identity_id bytea NOT NULL REFERENCES signing_identities(id) ON DELETE CASCADE,
    since_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY(channel,identity_id)
);
-- Follow the channel VIEW precedence for tracking transitions only. Authorization
-- still runs in channels::require_device before any data is delivered.
CREATE FUNCTION channel_viewers(root bytea, child bytea, person bytea)
RETURNS TABLE(channel bytea,identity_id bytea) LANGUAGE sql STABLE AS $$
 SELECT s.id,m.identity_id FROM scopes s JOIN memberships m ON m.scope_id=s.parent_id
 LEFT JOIN protected_role_metadata e ON e.scope_id=m.scope_id AND e.kind=1
 CROSS JOIN LATERAL (
   SELECT coalesce(bit_or(r.permissions),0) | coalesce(e.permissions,1) AS bits
   FROM role_assignments a JOIN roles r ON r.scope_id=a.scope_id AND r.id=a.role_id
   WHERE a.scope_id=m.scope_id AND a.identity_id=m.identity_id
 ) p
 LEFT JOIN LATERAL (
   SELECT bool_or(o.allow_bits & 1 = 1) AS allowed FROM channel_overwrites o
   WHERE o.scope_id=s.id AND (o.allow_bits | o.deny_bits) & 1 = 1 AND
    (o.subject_kind=0 OR (o.subject_kind=2 AND o.subject_id=m.identity_id) OR
     (o.subject_kind=1 AND EXISTS(SELECT 1 FROM role_assignments a WHERE a.scope_id=m.scope_id
       AND a.identity_id=m.identity_id AND a.role_id=o.subject_id)))
   GROUP BY o.subject_kind ORDER BY o.subject_kind DESC LIMIT 1
 ) access ON true
 WHERE s.parent_id=root AND s.kind='community' AND NOT s.deleted
   AND (child IS NULL OR s.id=child) AND (person IS NULL OR m.identity_id=person)
   AND (NOT s.private OR EXISTS(SELECT 1 FROM channel_audience c WHERE c.scope_id=s.id AND c.identity_id=m.identity_id))
   AND (m.role='owner' OR p.bits & (1::bigint<<39) <> 0 OR coalesce(access.allowed,p.bits & 1 = 1))
$$;
CREATE FUNCTION channel_history_start(child bytea, person bytea) RETURNS bigint LANGUAGE sql STABLE AS $$
 SELECT CASE WHEN s.history_days IS NULL THEN 0 ELSE coalesce((
   SELECT ev.sequence FROM events ev WHERE ev.scope_id=s.id
    AND ev.accepted_at_ms >= ceil(extract(epoch FROM greatest(m.joined_at,a.since_at))*1000)::bigint
                              - s.history_days::bigint*86400000
   ORDER BY ev.accepted_at_ms, ev.sequence LIMIT 1),s.committed_sequence+1) END
 FROM scopes s JOIN memberships m ON m.scope_id=s.parent_id AND m.identity_id=person
 LEFT JOIN channel_access_since a ON a.channel=s.id AND a.identity_id=person
 WHERE s.id=child AND s.kind='community'
$$;

-- Opaque channel-only history envelopes. Scope authorization and each
-- recipient's history window are checked again at read time.
ALTER TABLE community_presentation ADD COLUMN history_links bytea[] NOT NULL DEFAULT '{}';
