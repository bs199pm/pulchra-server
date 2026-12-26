ALTER TABLE account_notifications DROP CONSTRAINT account_notifications_kind_check;
ALTER TABLE account_notifications ADD CONSTRAINT account_notifications_kind_check
    CHECK (kind IN ('follow', 'follow_request', 'community_join_request', 'dm_request', 'community_removed', 'community_join_approved'));
