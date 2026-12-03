SELECT p.entity_id AS entity_id,
       'visual basic: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%.vbs%'
    OR lower(p.cmdline) LIKE '%.vba%'
    OR lower(p.cmdline) LIKE '%wscript%'
    OR lower(p.cmdline) LIKE '%cscript%'
    OR lower(p.cmdline) LIKE '%vbscript%'
  )
