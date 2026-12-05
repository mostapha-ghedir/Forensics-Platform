SELECT entity_id,
  'LSASS protected-process mode disabled' AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%Control\Lsa%'
  AND value_name = 'RunAsPPL'
  AND value_data = '0'
