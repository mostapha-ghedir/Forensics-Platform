WITH live_registry AS (
  -- historical (VSS) rows are snapshot-era evidence, never current state
  SELECT * FROM registry_value WHERE snapshot_id IS NULL
)
-- IFEO Debugger: launching the target runs the attacker's binary instead.
SELECT entity_id,
       'IFEO Debugger for ' || key_path || ' -> ' || value_data AS summary,
       json_object('key_path', key_path, 'value_name', value_name,
                   'value_data', value_data, 'hive', hive,
                   'last_write', last_write) AS detail
FROM live_registry
WHERE value_name = 'Debugger'
  AND key_path LIKE '%Image File Execution Options%'
  AND value_data IS NOT NULL AND value_data <> ''
