SELECT entity_id, 'recently added Defender exclusion: ' || value_name AS summary,
  json_object('key_path', key_path, 'value_name', value_name, 'value_data',
              value_data, 'last_write', last_write) AS detail
FROM registry_value
WHERE snapshot_id IS NULL
  AND key_path LIKE '%Windows Defender\Exclusions%'
  AND last_write >= now() - INTERVAL 30 DAY
