SELECT h.owner_entity_id AS entity_id,
       'apc injection: ' || p.name || ' -> TID ' || CAST(h.target_pid AS VARCHAR) || ' access=' || CAST(h.granted_access AS VARCHAR) AS summary,
       json_object(
         'target_tid', h.target_pid,
         'target_name', h.target_name,
         'handle_type', h.handle_type,
         'granted_access', h.granted_access,
         'access_rights', json_group_array(
           CASE
             WHEN (h.granted_access & 2097151) = 2097151 THEN 'THREAD_ALL_ACCESS'
             WHEN (h.granted_access & 16) = 16 THEN 'THREAD_SET_CONTEXT'
             WHEN (h.granted_access & 2) = 2 THEN 'THREAD_SUSPEND_RESUME'
             WHEN (h.granted_access & 8) = 8 THEN 'THREAD_GET_CONTEXT'
             ELSE 'OTHER'
           END
         )
       ) AS detail
FROM handle h
JOIN process p ON p.entity_id = h.owner_entity_id
WHERE h.owner_entity_id IS NOT NULL
  AND h.handle_type = 'Thread'
  AND h.target_pid IS NOT NULL
  AND h.target_pid > 4
  AND (
    (h.granted_access & 16) = 16
    OR (h.granted_access & 2097151) = 2097151
  )
  AND (
    EXISTS (
      SELECT 1 FROM suspicious_thread st
      WHERE st.tid = h.target_pid
        AND (st.start_address > 4294967296 OR st.protection LIKE '%RWX%')
    )
  )
  AND (
    lower(p.name) NOT IN ('windbg.exe', 'vsdebugeng.dll', 'devenv.exe', 'procmon.exe', 'procexp.exe', 'procexp64.exe', 'procmon64.exe', 'perfmon.exe', 'wpr.exe')
    AND lower(p.name) NOT IN ('system', 'csrss.exe', 'wininit.exe', 'services.exe', 'smss.exe')
  )
GROUP BY h.owner_entity_id, p.name, h.target_pid, h.target_name, h.handle_type, h.granted_access