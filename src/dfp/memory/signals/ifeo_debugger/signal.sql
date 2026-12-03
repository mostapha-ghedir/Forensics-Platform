SELECT r.owner_entity_id AS entity_id,
       'ifeo debugger: ' || r.key_path || '\\' || r.value_name || ' = ' || r.value_data AS summary,
       json_object(
         'key_path', r.key_path,
         'value_name', r.value_name,
         'value_data', r.value_data,
         'key_type', r.key_type
       ) AS detail
FROM registry_key r
JOIN process p ON p.entity_id = r.owner_entity_id
WHERE r.owner_entity_id IS NOT NULL
  AND r.key_path LIKE '%\Image File Execution Options\%'
  AND lower(r.value_name) = 'debugger'
  AND r.value_data IS NOT NULL
  AND r.value_data != ''
  AND (
    -- Debugger points to suspicious locations
    lower(r.value_data) LIKE '%\temp\%'
    OR lower(r.value_data) LIKE '%\users\public\%'
    OR lower(r.value_data) LIKE '%\programdata\%'
    OR lower(r.value_data) LIKE '%\appdata\%'
    -- Target is a commonly abused system binary
    OR lower(r.key_path) LIKE '%\image file execution options\sethc.exe'
    OR lower(r.key_path) LIKE '%\image file execution options\utilman.exe'
    OR lower(r.key_path) LIKE '%\image file execution options\magnify.exe'
    OR lower(r.key_path) LIKE '%\image file execution options\narrator.exe'
    OR lower(r.key_path) LIKE '%\image file execution options\osk.exe'
    OR lower(r.key_path) LIKE '%\image file execution options\atbroker.exe'
    OR lower(r.key_path) LIKE '%\image file execution options\displayswitch.exe'
  )
  AND (
    -- Exclude known legitimate debuggers (VS, WinDbg, EDRs)
    lower(r.value_data) NOT LIKE '%\visual studio\%'
    AND lower(r.value_data) NOT LIKE '%\windbg\%'
    AND lower(r.value_data) NOT LIKE '%\debugdiag\%'
    AND lower(r.value_data) NOT LIKE '%\procmon\%'
    AND lower(r.value_data) NOT LIKE '%\sysinternals\%'
  )
GROUP BY r.owner_entity_id, r.key_path, r.value_name, r.value_data, r.key_type