SELECT p.entity_id AS entity_id,
       'file directory discovery: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE 'dir %'
    OR lower(p.cmdline) LIKE '%findstr%'
    OR lower(p.cmdline) LIKE '%get-childitem%'
    OR lower(p.cmdline) LIKE '%gci%'
    OR lower(p.cmdline) LIKE '%where /r%'
    OR lower(p.cmdline) LIKE '%dir /s%'
    OR lower(p.cmdline) LIKE '%dir /b%'
  )
  AND lower(p.cmdline) NOT LIKE '%windows\\system32\\dir.exe%'
