SELECT c.owner_entity_id AS entity_id,
       'connected to ' || min(c.remote_addr) || ':' || CAST(min(c.remote_port) AS VARCHAR)
         || ' (+' || CAST(count(*) - 1 AS VARCHAR) || ' more)' AS summary,
       json_object('connections', count(*)) AS detail
FROM connection c
WHERE c.state = 'ESTABLISHED' AND c.owner_entity_id IS NOT NULL AND c.remote_addr IS NOT NULL
  AND NOT (c.remote_addr LIKE '10.%' OR c.remote_addr LIKE '192.168.%' OR c.remote_addr LIKE '127.%'
           OR c.remote_addr LIKE '169.254.%' OR regexp_matches(c.remote_addr, '^172\.(1[6-9]|2[0-9]|3[01])\.')
           OR c.remote_addr IN ('0.0.0.0', '::', '::1') OR lower(c.remote_addr) LIKE 'fe80:%')
GROUP BY c.owner_entity_id
