SELECT entity_id,
  'event log retention shrunk: ' || key_path AS summary,
  json_object('key_path', key_path, 'value_name', value_name, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%Services\EventLog%'
  AND value_name = 'MaxSize'
  AND try_cast(value_data AS INTEGER) IS NOT NULL
  AND try_cast(value_data AS INTEGER) < 8192
