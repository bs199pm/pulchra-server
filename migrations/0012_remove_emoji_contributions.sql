DELETE FROM profile_contributions WHERE category = 'emojisAdded';
ALTER TABLE profile_contributions
    DROP CONSTRAINT profile_contributions_category_check,
    ADD CONSTRAINT profile_contributions_category_check
        CHECK (category IN ('messages', 'posts', 'reactions'));
