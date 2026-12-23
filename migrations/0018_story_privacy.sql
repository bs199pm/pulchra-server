ALTER TABLE social_policies ADD COLUMN stories_permission smallint NOT NULL DEFAULT 0
    CHECK (stories_permission BETWEEN 0 AND 2);
