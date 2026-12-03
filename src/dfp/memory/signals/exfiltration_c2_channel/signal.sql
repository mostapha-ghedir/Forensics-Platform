SELECT p.entity_id AS entity_id,
       'exfiltration over C2 channel: ' || p.cmdline || ' -> ' || c.remote_addr AS summary,
       json_object(
         'cmdline', p.cmdline,
         'pid', p.pid,
         'remote_addr', c.remote_addr,
         'remote_port', c.remote_port
       ) AS detail
FROM process p
JOIN connection c ON c.owner_entity_id = p.entity_id
WHERE c.remote_addr IS NOT NULL
  AND c.remote_addr NOT LIKE '127.%'
  AND c.remote_addr NOT LIKE '10.%'
  AND c.remote_addr NOT LIKE '172.16.%'
  AND c.remote_addr NOT LIKE '192.168.%'
  AND c.remote_port NOT IN (80, 443, 8080, 8443)
  AND (
    lower(p.cmdline) LIKE '%exfil%'
    OR lower(p.cmdline) LIKE '%upload%'
    OR lower(p.cmdline) LIKE '%send%'
    OR lower(p.cmdline) LIKE '%transfer%'
    OR lower(p.cmdline) LIKE '%beacon%'
    OR lower(p.cmdline) LIKE '%c2%'
  )
