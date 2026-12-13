ALTER TABLE account_notifications DROP CONSTRAINT account_notifications_kind_check;
ALTER TABLE account_notifications ADD CONSTRAINT account_notifications_kind_check
    CHECK (kind IN ('follow', 'follow_request', 'community_join_request', 'dm_request'));

-- Adopt still-pending invitations using their original signed admission event.
DO $$
DECLARE
  invitation record;
  next_sequence bigint;
BEGIN
  FOR invitation IN
    SELECT m.identity_id AS recipient, r.identity_id AS actor, r.device_id, r.operation_id, e.accepted_at_ms
    FROM memberships m JOIN scopes s ON s.id=m.scope_id
    JOIN operation_receipts r ON r.scope_id=m.scope_id AND r.sequence=m.admitted_sequence
    JOIN events e ON e.scope_id=r.scope_id AND e.sequence=r.sequence
    WHERE s.kind IN ('direct','group') AND NOT s.deleted AND NOT m.accepted
      AND m.ignored_at IS NULL AND e.record IS NOT NULL AND r.identity_id<>m.identity_id
    ORDER BY m.identity_id,e.accepted_at_ms,r.operation_id
  LOOP
    INSERT INTO notification_sequences VALUES(invitation.recipient,1)
      ON CONFLICT(identity_id) DO UPDATE SET sequence=notification_sequences.sequence+1
      RETURNING sequence INTO next_sequence;
    INSERT INTO account_notifications VALUES(invitation.recipient,next_sequence,invitation.actor,
      invitation.device_id,invitation.operation_id,'dm_request',
      COALESCE(invitation.accepted_at_ms,(extract(epoch FROM now())*1000)::bigint));
  END LOOP;
END;
$$;
