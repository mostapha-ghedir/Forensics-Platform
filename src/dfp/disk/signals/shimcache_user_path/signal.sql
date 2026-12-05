SELECT entity_id, 'shimcache lists a user-path binary: ' || value_name AS summary,
  json_object('path', value_name, 'entry', value_data) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%AppCompatCache%'
  AND lower(coalesce(value_name, '')) LIKE '%\users\%'
  AND lower(coalesce(value_name, '')) NOT LIKE '%\program files\%'
