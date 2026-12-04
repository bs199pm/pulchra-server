WITH actions AS (
    SELECT scope_id,object_id,current_sequence AS sequence FROM content_objects WHERE author=$2 AND NOT deleted
    UNION ALL
    SELECT r.scope_id,r.object_id,r.sequence FROM reactions r
    JOIN content_objects o USING(scope_id,object_id) WHERE r.actor=$2 AND r.active AND NOT o.deleted
)
, visible_candidates AS (
SELECT s.id AS channel,e.accepted_at_ms AS time_ms FROM actions a
JOIN scopes s ON s.id=a.scope_id AND s.parent_id=$1 AND s.kind='community' AND NOT s.deleted
JOIN events e USING(scope_id,sequence)
WHERE a.sequence>s.retained_after AND e.redacted_by IS NULL AND e.accepted_at_ms IS NOT NULL
  AND NOT EXISTS (SELECT 1 FROM case_post_hides h WHERE h.scope_id=a.scope_id AND h.object_id=a.object_id)
  AND NOT EXISTS (SELECT 1 FROM anonymous_identities i WHERE i.scope_id=a.scope_id AND i.object_id=a.object_id)
  AND NOT EXISTS (SELECT 1 FROM report_cases d WHERE d.discussion_scope_id=s.id)
UNION ALL
SELECT CASE WHEN root.owner_identity=$4 THEN root.id ELSE a.scope_id END,a.accepted_ms
FROM community_audit a JOIN scopes root ON root.id=a.community JOIN scopes target ON target.id=a.scope_id
WHERE $3 AND a.community=$1 AND a.actor=$2 AND (NOT target.deleted OR root.owner_identity=$4)
)
SELECT channel,max(time_ms) AS latest FROM visible_candidates GROUP BY channel ORDER BY latest DESC
