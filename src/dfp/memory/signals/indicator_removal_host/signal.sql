SELECT p.entity_id AS entity_id,
       'indicator removal: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%wevtutil cl%'
    OR lower(p.cmdline) LIKE '%wevtutil clear-log%'
    OR lower(p.cmdline) LIKE '%wevtutil sl%'
    OR lower(p.cmdline) LIKE '%cipher /w%'
    OR lower(p.cmdline) LIKE '%del *.evtx%'
    OR lower(p.cmdline) LIKE '%clear event%'
  )
