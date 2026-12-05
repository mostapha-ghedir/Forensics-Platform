SELECT a.entity_id,
  'amcache entry without a live file: ' || a.path AS summary,
  json_object('path', a.path, 'sha1', a.sha1, 'link_time', a.link_time) AS detail
FROM amcache_entry a
WHERE a.snapshot_id IS NULL
  AND NOT EXISTS (
    SELECT 1 FROM file_record f
    WHERE f.snapshot_id IS NULL
      AND replace(lower(f.path), 'c:', '') = replace(lower(a.path), 'c:', ''))
