SELECT p.entity_id AS entity_id,
       'valid accounts: ' || p.cmdline AS summary,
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
  AND (
    lower(p.cmdline) LIKE '%runas%'
    OR lower(p.cmdline) LIKE '%net use%'
    OR lower(p.cmdline) LIKE '%keycmd%'
    OR lower(p.cmdline) LIKE '%mimikatz%'
    OR lower(p.cmdline) LIKE '%kekeo%'
    OR lower(p.cmdline) LIKE '%rubeus%'
  )
