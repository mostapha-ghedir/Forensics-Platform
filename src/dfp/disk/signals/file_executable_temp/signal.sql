SELECT entity_id, 'executable staged in temp/public: ' || path AS summary,
  json_object('path', path, 'size', size, 'crtime', crtime) AS detail
FROM file_record
WHERE snapshot_id IS NULL AND is_deleted = FALSE
  AND regexp_matches(lower(coalesce(extension, '')), '^(exe|dll|scr|ps1|bat|js|vbs|hta|jar)$')
  AND (lower(path) LIKE '%\temp\%' OR lower(path) LIKE '%\public\%'
       OR lower(path) LIKE '%\programdata\%')
