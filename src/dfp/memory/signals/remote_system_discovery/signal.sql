SELECT p.entity_id AS entity_id,
       'remote system discovery: ' || p.cmdline AS summary,
       json_object(
         'cmdline', p.cmdline,
         'pid', p.pid,
         'remote_addr', c.remote_addr,
         'remote_port', c.remote_port
       ) AS detail
FROM process p
JOIN connection c ON c.owner_entity_id = p.entity_id
WHERE (
    lower(p.cmdline) LIKE '%net view%'
    OR lower(p.cmdline) LIKE '%ping %'
    OR lower(p.cmdline) LIKE '%nbtstat%'
    OR lower(p.cmdline) LIKE '%net computers%'
    OR lower(p.cmdline) LIKE '%net group /domain%'
  )
  AND c.remote_addr IS NOT NULL
  AND c.remote_addr NOT LIKE '127.%'
  AND c.remote_addr NOT LIKE '10.%'
  AND c.remote_addr NOT LIKE '172.16.%'
  AND c.remote_addr NOT LIKE '192.168.%'
