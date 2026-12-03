SELECT p.entity_id AS entity_id,
       'ingress tool transfer: ' || p.cmdline AS summary,
       json_object(
         'cmdline', p.cmdline,
         'pid', p.pid,
         'image_path', p.image_path,
         'remote_addr', c.remote_addr,
         'remote_port', c.remote_port
       ) AS detail
FROM process p
JOIN connection c ON c.owner_entity_id = p.entity_id
WHERE (
    lower(p.cmdline) LIKE '%curl%'
    OR lower(p.cmdline) LIKE '%wget%'
    OR lower(p.cmdline) LIKE '%bitsadmin%'
    OR lower(p.cmdline) LIKE '%certutil%'
    OR lower(p.cmdline) LIKE '%invoke-webrequest%'
    OR lower(p.cmdline) LIKE '%iwr%'
    OR lower(p.cmdline) LIKE '%invoke-restmethod%'
    OR lower(p.cmdline) LIKE '%start-bitstransfer%'
  )
  AND c.remote_addr IS NOT NULL
  AND c.remote_port IS NOT NULL
  AND c.remote_addr NOT LIKE '127.%'
  AND c.remote_addr NOT LIKE '10.%'
  AND c.remote_addr NOT LIKE '172.16.%'
  AND c.remote_addr NOT LIKE '192.168.%'
