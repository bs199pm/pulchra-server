-- Start profile statistics at the introduction of the anonymous-channel rule.
TRUNCATE TABLE profile_contributions;
ALTER TABLE profile_contributions DROP CONSTRAINT profile_contributions_pkey,
    DROP COLUMN public, ADD PRIMARY KEY (identity_id, community_id, category);
