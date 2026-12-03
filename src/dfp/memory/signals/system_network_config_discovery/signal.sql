SELECT p.entity_id AS entity_id,
       'network config discovery: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%ipconfig%'
    OR lower(p.cmdline) LIKE '%netsh%'
    OR lower(p.cmdline) LIKE '%nslookup%'
    OR lower(p.cmdline) LIKE '%ifconfig%'
    OR lower(p.cmdline) LIKE '%ipconfig /all%'
  )
  AND lower(p.image_path) NOT LIKE '%windows\\system32\\ipconfig.exe%'
  AND lower(p.image_path) NOT LIKE '%windows\\system32\\netsh.exe%'
  AND lower(p.image_path) NOT LIKE '%windows\\system32\\nslookup.exe%'
