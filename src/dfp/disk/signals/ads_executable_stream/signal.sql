SELECT entity_id, 'executable hidden in an ADS: ' || path || ':' || ads_name AS summary,
  json_object('path', path, 'ads_name', ads_name, 'size', size) AS detail
FROM file_record
WHERE snapshot_id IS NULL AND ads_name IS NOT NULL
  AND regexp_matches(lower(ads_name), '\.(exe|dll|scr|ps1|bat|cmd|vbs|js|hta|jar)$')
