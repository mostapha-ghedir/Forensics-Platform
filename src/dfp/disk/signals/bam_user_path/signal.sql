SELECT entity_id, 'background execution from user path: ' || path AS summary,
  json_object('path', path, 'sid', sid, 'last_run_time', last_run_time) AS detail
FROM bam_entry WHERE snapshot_id IS NULL
  AND lower(path) LIKE '%\users\%' AND lower(path) NOT LIKE '%\program files\%'
