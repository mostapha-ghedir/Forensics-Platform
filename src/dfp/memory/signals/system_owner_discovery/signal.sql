SELECT p.entity_id AS entity_id,
       'owner/user discovery: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%whoami%'
    OR lower(p.cmdline) LIKE '%quser%'
    OR lower(p.cmdline) LIKE '%qwinsta%'
    OR lower(p.cmdline) LIKE '%username%'
    OR lower(p.cmdline) LIKE '%echo %username%%'
  )
  AND lower(p.image_path) NOT LIKE '%windows\\system32\\whoami.exe%'
  AND lower(p.image_path) NOT LIKE '%windows\\system32\\quser.exe%'
