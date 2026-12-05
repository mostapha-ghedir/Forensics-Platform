SELECT entity_id,
  'firewall profile disabled: ' || key_path AS summary,
  json_object('key_path', key_path, 'value_data', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%FirewallPolicy%'
  AND value_name = 'EnableFirewall'
  AND value_data = '0'
