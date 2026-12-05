SELECT entity_id,
  'AppInit/AppCert DLL configured: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND (key_path LIKE '%AppInit%' OR key_path LIKE '%AppCertDlls%'
       OR value_name = 'AppInit_DLLs')
  AND value_name IS NOT NULL
  AND replace(replace(value_data, ' ', ''), '"', '') NOT IN ('', '0')
