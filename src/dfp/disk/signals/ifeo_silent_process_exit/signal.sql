SELECT entity_id,
  'SilentProcessExit spawn on exit: ' || value_data AS summary,
  json_object('key_path', key_path, 'value_name', value_name, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%Image File Execution Options%'
  AND key_path LIKE '%SilentProcessExit%'
  AND value_name IN ('MonitorProcess', 'MonitorProcess2')
  AND value_data IS NOT NULL
  AND length(value_data) > 0
