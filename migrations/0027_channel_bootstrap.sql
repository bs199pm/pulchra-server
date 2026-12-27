-- Reuse one encrypted presentation per scope. Never include a restricted audience.
CREATE VIEW public_channel_bootstrap AS
SELECT s.id, s.parent_id, r.owner_identity, c.key_epoch, c.parent_epoch,
       c.removal_sequence, c.boundary, c.revision
FROM scopes s JOIN scopes r ON r.id=s.parent_id
JOIN channel_epochs c ON c.channel_id=s.id AND c.key_epoch=s.key_epoch AND c.parent_epoch=r.key_epoch
WHERE r.kind='community' AND s.kind='community' AND NOT s.deleted AND NOT r.deleted
  AND NOT s.private AND NOT s.anonymous_only AND s.community_channel_key IS NOT NULL
  AND NOT EXISTS(SELECT 1 FROM protected_role_metadata WHERE scope_id=r.id AND kind=1 AND permissions & 1=0)
  AND NOT EXISTS(SELECT 1 FROM channel_overwrites WHERE scope_id=s.id AND deny_bits & 1<>0)
  AND NOT EXISTS(SELECT 1 FROM report_restrictions WHERE root_id=r.id AND (channel_id IS NULL OR channel_id=s.id)
      AND reversed_at IS NULL AND denied & 1<>0 AND (expires_at IS NULL OR expires_at>statement_timestamp()));
