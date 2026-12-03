-- Non-system process holds a handle to the SAM registry hive or SAM database file.
-- Legitimate holder: lsass.exe only. Any other process accessing SAM is suspicious.
SELECT h.owner_entity_id AS entity_id,
       'SAM credential access: ' || p.name || ' holds handle to ' || h.target_name AS summary,
       json_object('process', p.name, 'pid', p.pid,
                   'target', h.target_name, 'handle_type', h.handle_type,
                   'granted_access', h.granted_access) AS detail
FROM handle h
JOIN process p ON p.entity_id = h.owner_entity_id
WHERE h.owner_entity_id IS NOT NULL
  AND (
       lower(h.target_name) LIKE '%\sam%'
    OR lower(h.target_name) LIKE '%security account manager%'
    OR lower(h.target_name) LIKE '%\registry\machine\sam%'
  )
  AND lower(p.name) NOT IN ('lsass.exe', 'system', 'smss.exe', 'csrss.exe',
                            'wininit.exe', 'services.exe')
GROUP BY h.owner_entity_id, p.name, p.pid, h.target_name, h.handle_type, h.granted_access
