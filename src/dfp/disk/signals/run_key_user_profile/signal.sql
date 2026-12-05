SELECT entity_id,
  'Run key points into a user-writable path: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND (key_path LIKE '%CurrentVersion\Run%' OR key_path LIKE '%Policies\Explorer\Run%')
  AND lower(value_data) LIKE '%\users\%'
  AND lower(value_data) NOT LIKE '%\program files\%'
