SELECT entity_id,
  'autorun launches through a proxy interpreter: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%CurrentVersion\Run%'
  AND (regexp_matches(lower(value_data),
      '\b(mshta|wscript|cscript|rundll32|regsvr32|msiexec|installutil|certutil|bitsadmin)\b')
       OR regexp_matches(lower(value_data), 'urlcache|/transfer|\bjavascript:|\bvbscript:'))
