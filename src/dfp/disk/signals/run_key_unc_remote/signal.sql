SELECT entity_id, 'autorun launches from a network share: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%CurrentVersion\Run%'
  AND left(value_data, 2) = '\\'
