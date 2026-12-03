SELECT p.entity_id AS entity_id,
       'credentials in files: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%.txt%password%'
    OR lower(p.cmdline) LIKE '%.xml%password%'
    OR lower(p.cmdline) LIKE '%.ini%password%'
    OR lower(p.cmdline) LIKE '%.yaml%password%'
    OR lower(p.cmdline) LIKE '%.json%password%'
    OR lower(p.cmdline) LIKE '%.csv%credential%'
    OR lower(p.cmdline) LIKE '%.log%password%'
    OR lower(p.cmdline) LIKE '%findstr /s password%'
    OR lower(p.cmdline) LIKE '%findstr /s cred%'
  )
