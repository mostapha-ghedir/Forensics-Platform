SELECT owner_entity_id AS entity_id,
       'PE injection in memory: ' || tag AS summary,
       json_object('tag', tag, 'owner_pid', owner_pid, 'start_vpn', start_vpn, 'protection', protection) AS detail
FROM malfind_hit
WHERE (
    tag LIKE '%PE%'
    OR tag LIKE '%INJECTED%'
    OR tag LIKE '%MALFIND%'
    OR upper(tag) LIKE '%PE%'
  )
  AND owner_entity_id IS NOT NULL
