SELECT entity_id,
  'non-standard LSA package configured: ' || value_data AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%Control\Lsa%'
  AND value_name IN ('Notification Packages', 'Security Packages')
  AND lower(value_data) NOT IN
      ('wdigest.dll', 'tspkg.dll', 'kerberos.dll', 'msv1_0.dll', 'schannel.dll',
       'digest.dll', 'credssp.dll', 'pku2u.dll', 'nwssoc.dll', 'rsaenh.dll')
  AND value_data IS NOT NULL
  AND length(value_data) > 0
