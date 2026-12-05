WITH appinit AS (
  SELECT entity_id, key_path, value_data FROM registry_value
  WHERE value_name = 'AppInit_DLLs' AND snapshot_id IS NULL
    AND replace(replace(value_data, ' ', ''), '"', '') NOT IN ('', '0')
),
armed AS (
  SELECT 1 FROM registry_value
  WHERE value_name = 'LoadAppInit_DLLs' AND snapshot_id IS NULL
    AND try_cast(value_data AS INTEGER) = 1
)
SELECT a.entity_id, 'AppInit injection armed: ' || a.value_data AS summary,
  json_object('key_path', a.key_path, 'dll', a.value_data) AS detail
FROM appinit a WHERE EXISTS (SELECT 1 FROM armed)
