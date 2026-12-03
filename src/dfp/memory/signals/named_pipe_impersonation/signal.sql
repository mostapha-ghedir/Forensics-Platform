-- Named pipe handle from a process running in a user-writable location.
-- Potato/PrintSpoofer pattern: create a named pipe, wait for SYSTEM to connect,
-- then impersonate. The pipe handle from a Temp/AppData process is the indicator.
SELECT h.owner_entity_id AS entity_id,
       'named pipe handle from user-writable process: ' || p.name AS summary,
       json_object('process', p.name, 'pid', p.pid, 'image_path', p.image_path,
                   'pipe_name', h.target_name, 'granted_access', h.granted_access) AS detail
FROM handle h
JOIN process p ON p.entity_id = h.owner_entity_id
WHERE h.owner_entity_id IS NOT NULL
  AND h.handle_type = 'File'
  AND lower(h.target_name) LIKE '%\pipe\%'
  AND p.image_path IS NOT NULL
  AND (
       lower(p.image_path) LIKE '%\temp\%'
    OR lower(p.image_path) LIKE '%\appdata\%'
    OR lower(p.image_path) LIKE '%\users\public\%'
    OR lower(p.image_path) LIKE '%\programdata\%'
  )
  AND lower(p.name) NOT IN ('system', 'lsass.exe', 'services.exe', 'svchost.exe',
                            'winlogon.exe', 'csrss.exe', 'smss.exe', 'wininit.exe')
GROUP BY h.owner_entity_id, p.name, p.pid, p.image_path, h.target_name, h.granted_access
