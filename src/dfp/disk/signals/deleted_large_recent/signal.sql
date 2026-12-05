-- Deleted, large, recently modified: consistent with post-intrusion cleanup.
SELECT entity_id,
       'recently deleted large file: ' || path AS summary,
       json_object('path', path, 'size', size, 'mtime', mtime) AS detail
FROM file_record
WHERE is_deleted
  AND size >= 5242880
  AND mtime IS NOT NULL
  AND mtime > now() - INTERVAL 30 DAY
