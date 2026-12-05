SELECT entity_id, 'HKCU COM server points into user space: ' || value_data AS summary,
  json_object('key_path', key_path, 'value_name', value_name, 'value_data',
              value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND hive = 'NTUSER.DAT'
  AND key_path LIKE '%CLSID%InprocServer32%'
  AND lower(coalesce(value_data, '')) LIKE '%\users\%'
