ALTER TABLE account_notifications DROP CONSTRAINT account_notifications_kind_check;
ALTER TABLE account_notifications ADD CONSTRAINT account_notifications_kind_check
    CHECK (kind IN ('follow', 'follow_request', 'community_join_request'));

-- Notify the current owner about requests already waiting at upgrade time.
DO $$
DECLARE
  request record;
  next_sequence bigint;
BEGIN
  FOR request IN
    SELECT s.owner_identity AS recipient,j.identity_id,j.device_id,j.operation_id
    FROM join_requests j JOIN scopes s ON s.id=j.scope_id
    JOIN invitations i ON i.scope_id=j.scope_id AND i.verifier=j.verifier
    WHERE j.status='pending' AND NOT s.deleted AND NOT i.revoked AND NOT i.removed
      AND (i.expires IS NULL OR i.expires>extract(epoch FROM now()))
    ORDER BY s.owner_identity,j.operation_id
  LOOP
    INSERT INTO notification_sequences VALUES(request.recipient,1)
      ON CONFLICT(identity_id) DO UPDATE SET sequence=notification_sequences.sequence+1
      RETURNING sequence INTO next_sequence;
    INSERT INTO account_notifications VALUES(request.recipient,next_sequence,request.identity_id,
      request.device_id,request.operation_id,'community_join_request',(extract(epoch FROM now())*1000)::bigint);
  END LOOP;
END;
$$;

CREATE FUNCTION public.clear_join_request_notification() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  recipient_id bytea;
BEGIN
  DELETE FROM account_notifications WHERE actor=NEW.identity_id AND device=NEW.device_id
    AND operation=NEW.operation_id AND kind='community_join_request' RETURNING recipient INTO recipient_id;
  IF recipient_id IS NOT NULL THEN
    PERFORM pg_notify('pulchra_inbox_change',encode(recipient_id,'hex'));
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER join_request_decided AFTER UPDATE OF status ON join_requests
FOR EACH ROW WHEN (OLD.status='pending' AND NEW.status<>'pending')
EXECUTE FUNCTION public.clear_join_request_notification();
