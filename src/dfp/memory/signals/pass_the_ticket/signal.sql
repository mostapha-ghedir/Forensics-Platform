SELECT p.entity_id AS entity_id,
       'pass-the-ticket: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%kerberos%'
    OR lower(p.cmdline) LIKE '%ticket%'
    OR lower(p.cmdline) LIKE '%rubeus%'
    OR lower(p.cmdline) LIKE '%kirby%'
    OR lower(p.cmdline) LIKE '%ptt%'
    OR lower(p.cmdline) LIKE '%pass-the-ticket%'
  )
