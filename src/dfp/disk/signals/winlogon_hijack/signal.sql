SELECT entity_id,
  'Winlogon ' || value_name || ' hijacked: ' || value_data AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%Winlogon%'
  AND value_name IN ('Shell', 'Userinit')
  AND (
    (value_name = 'Shell'
     AND replace(value_data, ', explorer.exe', '') NOT IN ('explorer.exe', 'Explorer.exe'))
    OR (value_name = 'Userinit' AND value_data NOT LIKE '%userinit.exe,%')
  )
