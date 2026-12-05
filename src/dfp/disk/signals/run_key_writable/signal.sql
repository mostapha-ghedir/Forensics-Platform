WITH live_registry AS (
  -- historical (VSS) rows are snapshot-era evidence, never current state
  SELECT * FROM registry_value WHERE snapshot_id IS NULL
)
-- Run key entry pointing into a user-writable directory.
SELECT entity_id,
       'Run key persistence in user-writable path: ' || value_name AS summary,
       json_object('hive', hive, 'key_path', key_path, 'value_name', value_name,
                   'value_data', value_data, 'last_write', last_write) AS detail
FROM live_registry
WHERE lower(key_path) LIKE '%\currentversion\run%'
  AND value_data IS NOT NULL
  AND (
       lower(value_data) LIKE '%\temp\%'
    OR lower(value_data) LIKE '%\appdata\%'
    OR lower(value_data) LIKE '%\users\public\%'
    OR lower(value_data) LIKE '%\programdata\%'
  )
  AND lower(value_data) NOT LIKE '%\windows\%'
