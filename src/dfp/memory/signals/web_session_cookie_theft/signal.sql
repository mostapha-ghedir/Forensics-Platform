SELECT p.entity_id AS entity_id,
       'web session cookie theft: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%cookie%'
    OR lower(p.cmdline) LIKE '%sessionid%'
    OR lower(p.cmdline) LIKE '%auth_token%'
    OR lower(p.cmdline) LIKE '%x-session%'
    OR lower(p.cmdline) LIKE '%steal cookie%'
  )
