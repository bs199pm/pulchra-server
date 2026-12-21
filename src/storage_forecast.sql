-- Continuation of community_storage's WITH query. Only project bytes that
-- cleanup can remove. Event positions and other persistent rows stay in totals.
, channels AS (
    SELECT id, retention_days, least(7, retention_days) AS window_days
    FROM scopes WHERE parent_id=$1 AND NOT deleted
), payload AS (
    -- Message cleanup uses the original acceptance time even after edits.
    SELECT v.scope_id, first_value(e.accepted_at_ms) OVER
        (PARTITION BY v.scope_id,v.object_id ORDER BY v.sequence) AS accepted,
        pg_column_size(e.record)+pg_column_size(e.ed_signature)+pg_column_size(e.ml_signature) AS bytes
    FROM object_versions v JOIN events e USING(scope_id,sequence)
    WHERE v.scope_id IN (SELECT id FROM channels) AND e.record IS NOT NULL
    UNION ALL
    SELECT r.scope_id, e.accepted_at_ms,
        pg_column_size(e.record)+pg_column_size(e.ed_signature)+pg_column_size(e.ml_signature)
    FROM reactions r JOIN events e USING(scope_id,sequence)
    WHERE r.scope_id IN (SELECT id FROM channels) AND r.active AND e.record IS NOT NULL
    UNION ALL
    -- A committed file is counted once, independent of its reference count.
    SELECT b.scope_id,e.accepted_at_ms,b.length
    FROM blobs b JOIN events e ON e.scope_id=b.scope_id AND e.sequence=b.source_sequence
    WHERE b.scope_id IN (SELECT id FROM channels) AND b.state='committed' AND NOT b.reclaimed
), aged AS (
    SELECT c.id, c.window_days, c.retention_days, p.bytes,
        (extract(epoch FROM now())*1000-p.accepted)/86400000 AS age
    FROM payload p JOIN channels c ON c.id=p.scope_id WHERE p.accepted IS NOT NULL
), buckets AS (
    SELECT id, window_days, retention_days,
        CASE WHEN retention_days IS NULL THEN 8
             ELSE greatest(1,least(8,floor(retention_days-age)+1)) END AS expires,
        sum(bytes) AS bytes,
        coalesce(sum(bytes) FILTER (WHERE age<window_days),0)/window_days AS daily
    FROM aged GROUP BY id, window_days, retention_days, expires
)
-- Index zero measures today. New arrivals also expire under short policies.
SELECT totals.bytes, ARRAY(
    SELECT round(coalesce(sum(
        CASE WHEN expires>ahead THEN bytes ELSE 0 END
        + daily*least(ahead,retention_days)),0))::bigint
    FROM generate_series(0,7) ahead LEFT JOIN buckets ON true
    GROUP BY ahead ORDER BY ahead
) FROM totals
