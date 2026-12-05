WITH g AS (
  SELECT replace(lower(path), 'c:', '') norm, count(DISTINCT sid) sids
  FROM bam_entry WHERE snapshot_id IS NULL GROUP BY 1
)
SELECT b.entity_id, 'binary executed by ' || g.sids || ' accounts: ' || b.path AS summary,
  json_object('path', b.path, 'sids', g.sids, 'sid', b.sid) AS detail
FROM bam_entry b JOIN g ON replace(lower(b.path), 'c:', '') = g.norm
WHERE g.sids >= 2 AND lower(b.path) LIKE '%\users\%'
