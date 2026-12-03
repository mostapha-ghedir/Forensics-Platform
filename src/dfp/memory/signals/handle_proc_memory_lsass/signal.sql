SELECT h.owner_entity_id AS entity_id,
       'dangerous handle: ' || p.name || ' (PID ' || CAST(h.target_pid AS VARCHAR) || ') ' || h.handle_type || ' access=' || CAST(h.granted_access AS VARCHAR) AS summary,
       json_object(
         'target_pid', h.target_pid,
         'target_name', h.target_name,
         'handle_type', h.handle_type,
         'granted_access', h.granted_access,
         'access_rights', json_group_array(
           CASE
             WHEN (h.granted_access & 2097151) = 2097151 THEN 'PROCESS_ALL_ACCESS'
             WHEN (h.granted_access & 16) = 16 THEN 'PROCESS_VM_READ'
             WHEN (h.granted_access & 32) = 32 THEN 'PROCESS_VM_WRITE'
             WHEN (h.granted_access & 8) = 8 THEN 'PROCESS_VM_OPERATION'
             WHEN (h.granted_access & 1024) = 1024 THEN 'PROCESS_QUERY_LIMITED_INFORMATION'
             WHEN (h.granted_access & 4096) = 4096 THEN 'PROCESS_QUERY_INFORMATION'
             ELSE 'OTHER'
           END
         )
       ) AS detail
FROM handle h
JOIN process p ON p.entity_id = h.owner_entity_id
WHERE h.owner_entity_id IS NOT NULL
  AND h.target_pid IS NOT NULL
  AND h.target_pid > 4
  AND (
    lower(h.target_name) = 'lsass.exe'
    OR lower(h.target_name) = 'winlogon.exe'
    OR lower(h.target_name) = 'csrss.exe'
    OR lower(h.target_name) = 'services.exe'
    OR lower(h.target_name) = 'smss.exe'
    OR lower(h.target_name) = 'system'
  )
  AND (
    (h.granted_access & 16) = 16
    OR (h.granted_access & 32) = 32
    OR (h.granted_access & 8) = 8
    OR (h.granted_access & 2097151) = 2097151
  )
  AND (
    lower(p.name) NOT IN ('windbg.exe', 'vsdebugeng.dll', 'devenv.exe', 'procmon.exe', 'procexp.exe', 'procexp64.exe', 'procmon64.exe')
    AND lower(p.name) NOT IN ('system', 'csrss.exe', 'wininit.exe', 'services.exe', 'smss.exe')
  )
GROUP BY h.owner_entity_id, p.name, h.target_pid, h.target_name, h.handle_type, h.granted_access