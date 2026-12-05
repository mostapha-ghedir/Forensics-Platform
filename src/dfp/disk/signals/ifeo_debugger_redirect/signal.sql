SELECT entity_id,
  'IFEO debugger redirect for ' || key_path AS summary,
  json_object('key_path', key_path, 'debugger', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%Image File Execution Options%'
  AND value_name = 'Debugger'
  AND value_data IS NOT NULL
  AND length(value_data) > 0
