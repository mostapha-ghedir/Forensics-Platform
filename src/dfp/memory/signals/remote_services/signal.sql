SELECT p.entity_id AS entity_id,
       'remote services: ' || p.cmdline AS summary,
       json_object(
         'cmdline', p.cmdline,
         'pid', p.pid,
         'remote_addr', c.remote_addr,
         'remote_port', c.remote_port
       ) AS detail
FROM process p
JOIN connection c ON c.owner_entity_id = p.entity_id
WHERE (
    lower(p.cmdline) LIKE '%mstsc%'
    OR lower(p.cmdline) LIKE '%enter-pssession%'
    OR lower(p.cmdline) LIKE '%invoke-command%'
    OR lower(p.cmdline) LIKE '%wmic /node%'
    OR lower(p.cmdline) LIKE '%psexec%'
    OR lower(p.cmdline) LIKE '%winrs%'
    OR lower(p.cmdline) LIKE '%\\\\admin$%'
    OR lower(p.cmdline) LIKE '%\\\\c$%'
    OR lower(p.cmdline) LIKE '%\\\\ipc$%'
  )
  AND c.remote_addr IS NOT NULL
  AND c.remote_port IN (3389, 445, 5985, 5986, 135, 139)
