WITH f AS (
  SELECT DISTINCT p.entity_id, p.create_time
  FROM process p JOIN signal_hits h ON h.entity_id = p.entity_id AND h.level = 1 AND h.benign = 0
  WHERE p.create_time IS NOT NULL
)
SELECT a.entity_id,
       'Part of a burst: ' || CAST(count(*) AS VARCHAR) || ' flagged processes started within 5 minutes' AS summary,
       json_object('burst_size', count(*)) AS detail
FROM f a JOIN f b ON abs(epoch(a.create_time) - epoch(b.create_time)) <= 300
GROUP BY a.entity_id
HAVING count(*) >= 3
