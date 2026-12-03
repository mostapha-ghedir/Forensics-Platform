SELECT p.entity_id AS entity_id,
       'timestomp: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%timestomp%'
    OR lower(p.cmdline) LIKE '%setfiletime%'
    OR lower(p.cmdline) LIKE '%touch /t%'
    OR lower(p.cmdline) LIKE '%modify timestamp%'
  )
