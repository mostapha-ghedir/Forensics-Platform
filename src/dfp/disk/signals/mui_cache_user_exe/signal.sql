SELECT entity_id, 'MuiCache knows a user-path executable: ' || value_name AS summary,
  json_object('value_name', value_name, 'key_path', key_path) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%MuiCache%'
  AND lower(coalesce(value_name, '')) LIKE '%\users\%'
  AND regexp_matches(lower(value_name), '\.exe')
