SELECT c.owner_entity_id AS entity_id,
       'exfiltration alternative protocol: ' || c.protocol || ' ' || c.remote_addr || ':' || c.remote_port AS summary,
       json_object(
         'owner_pid', c.owner_pid,
         'remote_addr', c.remote_addr,
         'remote_port', c.remote_port,
         'protocol', c.protocol,
         'state', c.state
       ) AS detail
FROM connection c
WHERE c.remote_addr IS NOT NULL
  AND c.remote_port IS NOT NULL
  AND c.remote_addr NOT LIKE '127.%'
  AND c.remote_addr NOT LIKE '10.%'
  AND c.remote_addr NOT LIKE '172.16.%'
  AND c.remote_addr NOT LIKE '192.168.%'
  AND c.protocol IN ('DNS', 'ICMP', 'UDP')
  AND c.remote_port IN (53, 123, 161, 162, 389, 636)
