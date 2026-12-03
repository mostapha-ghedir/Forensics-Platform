SELECT p.entity_id AS entity_id,
       'unsecured credentials: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%password=%'
    OR lower(p.cmdline) LIKE '%pass=%'
    OR lower(p.cmdline) LIKE '%pwd=%'
    OR lower(p.cmdline) LIKE '%credential=%'
    OR lower(p.cmdline) LIKE '%secret=%'
    OR lower(p.cmdline) LIKE '%token=%'
    OR lower(p.cmdline) LIKE '%api_key=%'
    OR lower(p.cmdline) LIKE '%connection string%'
    OR lower(p.cmdline) LIKE '%password%'
    OR lower(p.cmdline) LIKE '%pass%'
    OR lower(p.cmdline) LIKE '%pwd%'
  )
