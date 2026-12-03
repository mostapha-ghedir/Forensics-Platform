SELECT c.owner_entity_id AS entity_id,
       'WinRM connection: ' || c.remote_addr || ':' || CAST(c.remote_port AS VARCHAR) AS summary,
       json_object('remote_addr', c.remote_addr, 'remote_port', c.remote_port, 'protocol', c.protocol) AS detail
FROM connection c
WHERE c.remote_port IN (5985, 5986) AND c.state = 'ESTABLISHED' AND c.owner_entity_id IS NOT NULL
