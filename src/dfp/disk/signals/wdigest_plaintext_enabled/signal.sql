SELECT entity_id,
  'WDigest plaintext credential caching enabled' AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%WDigest%'
  AND value_name = 'UseLogonCredential'
  AND value_data = '1'
