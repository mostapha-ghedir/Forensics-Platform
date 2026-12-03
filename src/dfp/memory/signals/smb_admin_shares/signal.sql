SELECT c.owner_entity_id AS entity_id,
       'SMB admin share: ' || c.remote_addr || ':445' AS summary,
       json_object('remote_addr', c.remote_addr, 'remote_port', c.remote_port, 'protocol', c.protocol) AS detail
FROM connection c
WHERE c.remote_port = 445 AND c.state = 'ESTABLISHED' AND c.owner_entity_id IS NOT NULL
