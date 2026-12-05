WITH live_registry AS (
  -- historical (VSS) rows are snapshot-era evidence, never current state
  SELECT * FROM registry_value WHERE snapshot_id IS NULL
)
-- UserAssist: the shell ran attack tooling (decoded registry values).
SELECT entity_id,
       'attack tool executed from shell: ' || value_name AS summary,
       json_object('app', value_name, 'userassist_data', value_data,
                   'key_path', key_path, 'last_write', last_write) AS detail
FROM live_registry
WHERE value_type = 'REG_BINARY(decoded)'
  AND key_path LIKE '%UserAssist%'
  AND (lower(value_name) LIKE '%mimikatz%'
       OR lower(value_name) LIKE '%rclone%'
       OR lower(value_name) LIKE '%psexec%'
       OR lower(value_name) LIKE '%sharphound%'
       OR lower(value_name) LIKE '%procdump%'
       OR lower(value_name) LIKE '%adfind%'
       OR lower(value_name) LIKE '%seatbelt%'
       OR lower(value_name) LIKE '%rubeus%'
       OR lower(value_name) LIKE '%wmiexec%'
       OR lower(value_name) LIKE '%ntdsutil%'
       OR lower(value_name) LIKE '%vssadmin%')
