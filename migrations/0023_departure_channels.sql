-- The community audit identifies the operation. Its receipt binds the
-- departure to the new epoch and the signed event's exact sequence.
CREATE INDEX community_departure_audit ON community_audit(community,actor,operation_id)
    WHERE action='member.leave';
CREATE VIEW community_departure_epochs AS
    SELECT a.community,o.sequence,o.key_epoch,a.accepted_ms
    FROM community_audit a JOIN operation_receipts o
        ON o.identity_id=a.actor AND o.operation_id=a.operation_id AND o.scope_id=a.community
    WHERE a.action='member.leave' AND a.scope_id=a.community;

-- An old leave bumped the child authority without appending an event.
-- Recover only untouched public children at that boundary. Existing key
-- assignments and later writes must never be reinterpreted.
INSERT INTO channel_epochs(channel_id,key_epoch,parent_epoch,removal_sequence,boundary,revision)
SELECT s.id,s.key_epoch,r.key_epoch,d.sequence,s.committed_sequence,s.revision
FROM community_departure_epochs d JOIN scopes r ON r.id=d.community AND r.key_epoch=d.key_epoch
JOIN scopes s ON s.parent_id=r.id
JOIN events e ON e.scope_id=s.id AND e.sequence=s.committed_sequence
WHERE r.kind='community' AND NOT r.deleted AND s.kind='community' AND NOT s.deleted
    AND s.key_epoch>1 AND s.revision>1 AND e.accepted_at_ms<=d.accepted_ms
    AND NOT s.private AND NOT s.anonymous_only AND s.community_channel_key IS NOT NULL
    AND NOT EXISTS(SELECT 1 FROM recipient_packages p WHERE p.scope_id=s.id AND p.key_epoch=s.key_epoch)
    AND NOT EXISTS(SELECT 1 FROM protected_role_metadata WHERE scope_id=r.id AND kind=1 AND permissions & 1=0)
    AND NOT EXISTS(SELECT 1 FROM channel_overwrites WHERE scope_id=s.id AND deny_bits & 1<>0)
    AND NOT EXISTS(SELECT 1 FROM report_restrictions WHERE root_id=r.id AND (channel_id IS NULL OR channel_id=s.id)
        AND reversed_at IS NULL AND denied & 1<>0 AND (expires_at IS NULL OR expires_at>statement_timestamp()))
ON CONFLICT DO NOTHING;
