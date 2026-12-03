-- Process holds cross-process handles with PROCESS_ALL_ACCESS (2097151) to another
-- process. This is a strong indicator of process manipulation/injection (ATT&CK T1562,
-- T1003). Legitimate system processes (lsass, services, svchost, etc.) are excluded.
-- Handles to lsass.exe from non-security tools are too common on clean systems and
-- are intentionally not flagged here to avoid noise.
SELECT h.owner_entity_id AS entity_id,
       'cross-process handle ALL_ACCESS: ' || coalesce(ANY_VALUE(h.target_name), '<unknown>') AS summary,
       json_object(
         'handle_type', ANY_VALUE(h.handle_type),
         'target_name', ANY_VALUE(h.target_name),
         'target_pid', ANY_VALUE(h.target_pid),
         'granted_access', ANY_VALUE(h.granted_access)
       ) AS detail
FROM handle h
JOIN process p ON p.entity_id = h.owner_entity_id
WHERE h.owner_entity_id IS NOT NULL
  AND h.target_pid IS NOT NULL
  AND h.target_pid <> h.owner_pid
  AND h.granted_access = 2097151
  -- Exclude known legitimate system processes
  AND lower(p.name) NOT IN ('system', 'lsass.exe', 'services.exe', 'svchost.exe',
                            'winlogon.exe', 'csrss.exe', 'smss.exe', 'wininit.exe',
                            'dllhost.exe', 'taskhost.exe', 'explorer.exe')
GROUP BY h.owner_entity_id