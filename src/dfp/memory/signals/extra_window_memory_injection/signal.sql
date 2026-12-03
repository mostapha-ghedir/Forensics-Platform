SELECT h.owner_entity_id AS entity_id,
       'ewm injection: ' || p.name || ' -> ' || pt.name || ' (PID ' || CAST(h.target_pid AS VARCHAR) || ') access=' || CAST(h.granted_access AS VARCHAR) AS summary,
       json_object(
         'target_pid', h.target_pid,
         'target_name', h.target_name,
         'handle_type', h.handle_type,
         'granted_access', h.granted_access,
         'target_has_user32', mr.has_user32,
         'target_has_rwx', mr.has_rwx
       ) AS detail
FROM handle h
JOIN process p ON p.entity_id = h.owner_entity_id
JOIN process pt ON pt.pid = h.target_pid
LEFT JOIN (
  SELECT owner_entity_id,
         MAX(CASE WHEN mapped_file LIKE '%user32.dll%' THEN 1 ELSE 0 END) AS has_user32,
         MAX(CASE WHEN protection LIKE '%RWX%' THEN 1 ELSE 0 END) AS has_rwx
  FROM memory_region
  GROUP BY owner_entity_id
) mr ON mr.owner_entity_id = pt.entity_id
WHERE h.owner_entity_id IS NOT NULL
  AND h.handle_type = 'Process'
  AND h.target_pid IS NOT NULL
  AND h.target_pid > 4
  AND (
    (h.granted_access & 32) = 32
    OR (h.granted_access & 8) = 8
    OR (h.granted_access & 2097151) = 2097151
  )
  AND lower(p.name) NOT IN ('windbg.exe', 'vsdebugeng.dll', 'devenv.exe', 'procmon.exe', 'procexp.exe', 'procexp64.exe', 'procmon64.exe')
  AND lower(p.name) NOT IN ('system', 'csrss.exe', 'wininit.exe', 'services.exe', 'smss.exe')
GROUP BY h.owner_entity_id, p.name, pt.name, h.target_pid, h.target_name, h.handle_type, h.granted_access, mr.has_user32, mr.has_rwx