-- A departed account has no membership or key grants. Keep the survivor's
-- admission, history boundary, read state and existing encryption epoch.
ALTER TABLE scopes ADD COLUMN archived_direct boolean NOT NULL DEFAULT false;

-- A new or unanswered DM can also have just one participant. Require evidence
-- that a deleted account participated before repairing an existing conversation.
UPDATE scopes s SET archived_direct = true
FROM memberships m
WHERE m.scope_id = s.id AND s.kind = 'direct' AND NOT s.deleted AND m.accepted
  AND NOT EXISTS (SELECT 1 FROM memberships p WHERE p.scope_id = s.id AND p.identity_id <> m.identity_id)
  AND EXISTS (
      SELECT 1 FROM operation_receipts r JOIN account_tombstones t ON t.identity_id = r.identity_id
      WHERE r.scope_id = s.id AND r.identity_id <> m.identity_id
  );
