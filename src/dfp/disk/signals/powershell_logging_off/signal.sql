SELECT entity_id,
  'PowerShell logging disabled: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%PowerShell%'
  AND value_name IN ('EnableScriptBlockLogging', 'EnableModuleLogging',
                     'EnableTranscripting')
  AND value_data = '0'
