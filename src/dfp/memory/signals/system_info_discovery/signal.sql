SELECT p.entity_id AS entity_id,
       'system info discovery: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%systeminfo%'
    OR lower(p.cmdline) LIKE '%hostname%'
    OR lower(p.cmdline) LIKE '%whoami%'
    OR lower(p.cmdline) LIKE '%ver %'
    OR lower(p.cmdline) LIKE '%wmic computersystem%'
    OR lower(p.cmdline) LIKE '%wmic os get%'
    OR lower(p.cmdline) LIKE '%set comp%'
    OR lower(p.cmdline) LIKE '%systemproperties%'
  )
