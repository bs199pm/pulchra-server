ALTER TABLE scopes ADD COLUMN is_story boolean NOT NULL DEFAULT false,
  ADD COLUMN story_expires_at_ms bigint,
  ADD CONSTRAINT story_lifetime CHECK (
    (NOT is_story AND story_expires_at_ms IS NULL) OR
    (is_story AND kind='post' AND (post_object IS NULL)=(story_expires_at_ms IS NULL))
  );
CREATE INDEX active_story_expiry ON scopes(story_expires_at_ms) WHERE is_story AND NOT deleted;
