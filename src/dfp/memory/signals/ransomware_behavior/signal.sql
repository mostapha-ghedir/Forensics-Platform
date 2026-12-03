-- Ransomware behavior: masqueraded process with C2 + injection indicators (RWX memory, suspicious threads)
WITH masq AS (
  -- Masquerade detection: process name matches system binary but runs from non-system path
  SELECT p.entity_id
  FROM process p
  WHERE p.entity_id IS NOT NULL
    AND p.image_path IS NOT NULL
    AND p.image_path != ''
    AND lower(p.name) IN ('notepad.exe', 'svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'smss.exe', 'taskhostw.exe', 'dllhost.exe', 'rundll32.exe', 'wmiprvse.exe', 'spoolsv.exe', 'taskhost.exe')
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
), injection AS (
  -- Processes with injection indicators: RWX private memory
  SELECT DISTINCT m.owner_entity_id AS entity_id
  FROM memory_region m
  WHERE m.protection = 'PAGE_EXECUTE_READWRITE'
    AND m.is_private = true
  
  UNION
  
  -- Suspicious threads (from vol3_suspicious_threads extractor)
  SELECT DISTINCT s.owner_entity_id AS entity_id
  FROM suspicious_thread s
)
SELECT p.entity_id AS entity_id,
       'ransomware behavior: ' || p.name || ' (PID ' || p.pid || ') masquerading with C2 and injection indicators' AS summary,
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
JOIN injection i ON p.entity_id = i.entity_id
GROUP BY p.entity_id, p.name, p.pid, p.ppid, p.image_path, p.cmdline, p.create_time