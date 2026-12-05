SELECT entity_id, 'recent file in a Startup folder: ' || path AS summary,
  json_object('path', path, 'crtime', crtime, 'size', size) AS detail
FROM file_record
WHERE snapshot_id IS NULL
  AND lower(path) LIKE '%\start menu\programs\startup%'
  AND crtime >= now() - INTERVAL 30 DAY
