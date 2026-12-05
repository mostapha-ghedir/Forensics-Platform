WITH live_registry AS (
  -- historical (VSS) rows are snapshot-era evidence, never current state
  SELECT * FROM registry_value WHERE snapshot_id IS NULL
)
-- ShimCache: an executed (CSRSS flag) binary in a staging path.
SELECT entity_id,
       'executed via shimcache: ' || value_name AS summary,
       json_object('path', value_name, 'cache_data', value_data,
                   'key_path', key_path, 'last_write', last_write) AS detail
FROM live_registry
WHERE value_type = 'REG_BINARY(decoded)'
  AND key_path LIKE '%AppCompatCache%'
  AND value_data LIKE 'executed=True%'
  AND (value_name LIKE '%\Users\Public\%'
       OR value_name LIKE '%\Temp\%'
       OR value_name LIKE '%\ProgramData\%'
       OR value_name LIKE '%\AppData\%')
