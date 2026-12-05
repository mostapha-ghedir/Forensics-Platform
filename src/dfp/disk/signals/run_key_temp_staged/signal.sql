SELECT entity_id, 'autorun command staged in Temp: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND (key_path LIKE '%CurrentVersion\Run%' OR key_path LIKE '%Winlogon%')
  AND lower(value_data) LIKE '%\temp\%'
