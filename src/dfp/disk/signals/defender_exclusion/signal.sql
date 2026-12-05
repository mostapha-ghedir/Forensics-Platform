WITH live_registry AS (
  -- historical (VSS) rows are snapshot-era evidence, never current state
  SELECT * FROM registry_value WHERE snapshot_id IS NULL
)
-- Any value under the Defender Exclusions key.
SELECT entity_id,
       'Defender exclusion path: ' || COALESCE(CAST(value_name AS VARCHAR), CAST(key_path AS VARCHAR)) AS summary,
       json_object('key_path', key_path, 'value_name', CAST(value_name AS VARCHAR),
                   'value_data', CAST(value_data AS VARCHAR),
                   'last_write', last_write) AS detail
FROM live_registry
WHERE lower(CAST(key_path AS VARCHAR)) LIKE '%windows defender%exclusions%'
