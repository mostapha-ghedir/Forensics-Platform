SELECT entity_id,
  'RunOnce stager: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%CurrentVersion\RunOnce%'
  AND (regexp_matches(lower(value_data), 'http://|https://|ftp://')
       OR regexp_matches(lower(value_data),
       'certurlcache|bitsadmin|powershell|mshta|wscript|curl\b|wget\b'))
