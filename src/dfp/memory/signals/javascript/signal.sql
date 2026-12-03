SELECT p.entity_id AS entity_id,
       'javascript: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%.js%'
    OR lower(p.cmdline) LIKE '%.jse%'
    OR lower(p.cmdline) LIKE '%mshta%'
    OR lower(p.cmdline) LIKE '%javascript%'
  )
