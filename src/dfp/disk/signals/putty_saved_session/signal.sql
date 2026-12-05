SELECT entity_id, 'saved SSH session: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_name', value_name, 'value_data',
              value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND (key_path LIKE '%SimonTatham%' OR key_path LIKE '%\PuTTY\Sessions%')
