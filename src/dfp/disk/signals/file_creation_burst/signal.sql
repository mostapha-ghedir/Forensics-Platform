WITH w AS (
  SELECT entity_id, path, crtime,
    regexp_replace(path, '\\[^\\]+$', '') AS dir
  FROM file_record WHERE snapshot_id IS NULL AND crtime IS NOT NULL
),
g AS (
  SELECT dir, date_trunc('hour', crtime) hr, count(*) c, min(entity_id) eid
  FROM w GROUP BY dir, date_trunc('hour', crtime)
)
SELECT eid AS entity_id, 'mass file creation: ' || c || ' files in ' || dir || ' in 1h'
  AS summary,
  json_object('directory', dir, 'count', c) AS detail
FROM g WHERE c >= 200
