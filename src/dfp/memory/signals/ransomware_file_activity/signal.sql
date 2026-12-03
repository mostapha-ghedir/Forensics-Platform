-- Ransomware file activity: masqueraded process with outbound connection and user file handles
WITH masq AS (
  -- Masquerade detection: process name matches system binary but runs from non-system path
  SELECT p.entity_id
  FROM process p
  WHERE p.entity_id IS NOT NULL
    AND p.image_path IS NOT NULL
    AND p.image_path != ''
    AND lower(p.name) IN ('notepad.exe', 'svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'smss.exe', 'taskhostw.exe', 'dllhost.exe', 'rundll32.exe', 'wmiprvse.exe', 'spoolsv.exe')
    AND (
      lower(p.image_path) NOT LIKE '%\windows\system32\%'
      AND lower(p.image_path) NOT LIKE '%\windows\syswow64\%'
      AND lower(p.image_path) NOT LIKE '%\windows\winsxs\%'
      AND lower(p.image_path) NOT LIKE '%\windows\servicing\%'
    )
    AND lower(p.image_path) NOT LIKE '%\windows\system32\wbem\%'
), c2 AS (
  -- Processes with outbound connections to suspicious IPs (non-RFC1918, non-local)
  SELECT DISTINCT c.owner_entity_id AS entity_id
  FROM connection c
  WHERE c.state = 'ESTABLISHED'
    AND c.remote_addr IS NOT NULL
    AND NOT (c.remote_addr LIKE '10.%' OR c.remote_addr LIKE '192.168.%' OR c.remote_addr LIKE '127.%'
             OR c.remote_addr LIKE '169.254.%' OR c.remote_addr LIKE '172.1[6-9].%' OR c.remote_addr LIKE '172.2[0-9].%' OR c.remote_addr LIKE '172.3[0-1].%'
             OR c.remote_addr IN ('0.0.0.0', '::', '::1') OR lower(c.remote_addr) LIKE 'fe80:%')
), user_files AS (
  -- Handles to user directories (Documents, Pictures, Videos, Desktop, Downloads)
  SELECT DISTINCT h.owner_entity_id AS entity_id
  FROM handle h
  WHERE h.handle_type = 'File'
    AND (
      lower(h.target_name) LIKE '%\users\%\documents\%'
      OR lower(h.target_name) LIKE '%\users\%\pictures\%'
      OR lower(h.target_name) LIKE '%\users\%\videos\%'
      OR lower(h.target_name) LIKE '%\users\%\desktop\%'
      OR lower(h.target_name) LIKE '%\users\%\downloads\%'
      OR lower(h.target_name) LIKE '%\users\%\onedrive\%'
    )
)
SELECT p.entity_id AS entity_id,
       'ransomware candidate: ' || p.name || ' (PID ' || p.pid || ') masquerading with C2 and user file handles' AS summary,
       json_object(
         'name', p.name,
         'pid', p.pid,
         'ppid', p.ppid,
         'image_path', p.image_path,
         'cmdline', p.cmdline,
         'create_time', p.create_time
       ) AS detail
FROM process p
JOIN masq m ON p.entity_id = m.entity_id
JOIN c2 c ON p.entity_id = c.entity_id
JOIN user_files uf ON p.entity_id = uf.entity_id
GROUP BY p.entity_id, p.name, p.pid, p.ppid, p.image_path, p.cmdline, p.create_time