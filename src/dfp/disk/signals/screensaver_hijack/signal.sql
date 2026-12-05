SELECT entity_id,
  'screensaver set to a non-system executable: ' || value_data AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND value_name = 'SCRNSAVE.EXE'
  AND lower(value_data) LIKE '%\users\%'
