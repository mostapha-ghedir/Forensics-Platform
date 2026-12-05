SELECT entity_id,
  'RDP enabled (fDenyTSConnections=0)' AS summary,
  json_object('key_path', key_path) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%Terminal Server%'
  AND value_name = 'fDenyTSConnections'
  AND value_data = '0'
