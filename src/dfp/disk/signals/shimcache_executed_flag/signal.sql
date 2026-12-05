SELECT entity_id, 'shimcache execution flag set: ' || value_name AS summary,
  json_object('path', value_name, 'entry', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%AppCompatCache%'
  AND value_data LIKE 'executed=True%'
