SELECT entity_id, 'saved RDP destination: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_name', value_name) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%Terminal Server Client\Servers\%'
