SELECT p.entity_id AS entity_id,
       'network service discovery: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%netstat%'
    OR lower(p.cmdline) LIKE '%net view%'
    OR lower(p.cmdline) LIKE '%portqry%'
    OR lower(p.cmdline) LIKE '%nmap%'
    OR lower(p.cmdline) LIKE '%netstat -an%'
    OR lower(p.cmdline) LIKE '%netstat -ano%'
  )
  AND lower(p.image_path) NOT LIKE '%windows\\system32\\netstat.exe%'
