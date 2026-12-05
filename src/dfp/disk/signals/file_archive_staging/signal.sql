SELECT entity_id, 'large archive staged: ' || path AS summary,
  json_object('path', path, 'size', size, 'crtime', crtime) AS detail
FROM file_record
WHERE snapshot_id IS NULL AND is_deleted = FALSE
  AND regexp_matches(lower(coalesce(path, '')),
    '\.(zip|rar|7z|tar|gz|pst)(\.|$)')
  AND size > 100 * 1024 * 1024
  AND crtime >= now() - INTERVAL 30 DAY
