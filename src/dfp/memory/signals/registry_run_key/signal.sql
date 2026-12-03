SELECT r.owner_entity_id AS entity_id,
       'registry run key: ' || r.key_path || '\\' || r.value_name AS summary,
       json_object(
         'key_path', r.key_path,
         'value_name', r.value_name,
         'value_data', r.value_data,
         'key_type', r.key_type
       ) AS detail
FROM registry_key r
JOIN process p ON p.entity_id = r.owner_entity_id
WHERE r.owner_entity_id IS NOT NULL
  AND (
    r.key_path LIKE '%\Run%' 
    OR r.key_path LIKE '%\RunOnce%' 
    OR r.key_path LIKE '%\Winlogon%'
    OR r.key_path LIKE '%\AppInit_DLLs%'
    OR r.key_path LIKE '%\Image File Execution Options%'
  )
  AND (
    -- Suspicious value_data: points to Temp, Users\Public, ProgramData (but not AppData\Local\Microsoft\...)
    lower(r.value_data) LIKE '%\temp\%'
    OR lower(r.value_data) LIKE '%\users\public\%'
    OR lower(r.value_data) LIKE '%\programdata\%'
    OR (
      lower(r.value_data) LIKE '%\appdata\%'
      AND lower(r.value_data) NOT LIKE '%\appdata\local\microsoft\%'
      AND lower(r.value_data) NOT LIKE '%\appdata\roaming\microsoft\%'
    )
    -- Suspicious executable names
    OR lower(r.value_data) LIKE '%\temp\%\%.exe'
    OR lower(r.value_data) LIKE '%\appdata\%\%.exe'
    -- Suspicious value_name: not known legitimate names
    AND lower(r.value_name) NOT IN ('onedrive', 'teams', 'skype', 'spotify', 'steam', 'discord', 'chrome', 'firefox', 'edge', 'googleupdate', 'adobe', 'nvidia', 'intel', 'realtek')
  )
GROUP BY r.owner_entity_id, r.key_path, r.value_name, r.value_data, r.key_type