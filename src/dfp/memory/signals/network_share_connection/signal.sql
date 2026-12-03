SELECT p.entity_id AS entity_id,
       'network share connection: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%net use%'
    OR lower(p.cmdline) LIKE '\\\\%'
    OR lower(p.cmdline) LIKE '%admin$%'
    OR lower(p.cmdline) LIKE '%c$%'
    OR lower(p.cmdline) LIKE '%ipc$%'
  )
