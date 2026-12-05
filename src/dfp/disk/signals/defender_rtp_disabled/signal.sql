SELECT entity_id,
  'Defender protection disabled: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_name', value_name, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%Windows Defender%'
  AND value_name IN ('DisableRealtimeMonitoring', 'DisableBehaviorMonitoring',
                     'DisableAntiSpyware', 'DisableIOAVProtection', 'DisableScriptScanning')
  AND value_data IN ('1', '0x1', '1 (0x00000001)')
