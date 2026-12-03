SELECT s.owner_entity_id AS entity_id,
       'suspicious service: ' || s.target_name AS summary,
       json_object(
         'service_name', s.target_name,
         'target_pid', s.target_pid,
         'granted_access', s.granted_access
       ) AS detail
FROM handle s
JOIN process p ON p.entity_id = s.owner_entity_id
WHERE s.owner_entity_id IS NOT NULL
  AND s.handle_type = 'Service'
  AND (
    -- Suspicious paths: Temp, AppData, Users\Public, ProgramData
    lower(s.target_name) LIKE '%\temp\%'
    OR lower(s.target_name) LIKE '%\appdata\%'
    OR lower(s.target_name) LIKE '%\users\public\%'
    OR lower(s.target_name) LIKE '%\programdata\%'
    -- Non-system paths (not in System32 or SysWOW64)
    OR (lower(s.target_name) NOT LIKE '%\system32\%' 
        AND lower(s.target_name) NOT LIKE '%\syswow64\%'
        AND lower(s.target_name) NOT LIKE '%\windows\defender\%'
        AND lower(s.target_name) NOT LIKE '%\program files\%'
        AND lower(s.target_name) NOT LIKE '%\program files (x86)\%')
  )
GROUP BY s.owner_entity_id, s.target_name, s.target_pid, s.granted_access