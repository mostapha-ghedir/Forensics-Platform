SELECT entity_id, 'legacy executable extension staged: ' || path AS summary,
  json_object('path', path, 'extension', extension, 'size', size) AS detail
FROM file_record
WHERE snapshot_id IS NULL AND is_deleted = FALSE
  AND lower(coalesce(extension, '')) IN ('pif', 'scr', 'com', 'cpl')
  AND lower(path) LIKE '%\users\%'
