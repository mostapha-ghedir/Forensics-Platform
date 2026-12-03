SELECT p.entity_id AS entity_id,
       'data archived: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%winrar%'
    OR lower(p.cmdline) LIKE '%rar.exe%'
    OR lower(p.cmdline) LIKE '%7z.exe%'
    OR lower(p.cmdline) LIKE '%7za.exe%'
    OR lower(p.cmdline) LIKE '%7zm.exe%'
    OR lower(p.cmdline) LIKE '%tar.exe%'
    OR lower(p.cmdline) LIKE '%zip.exe%'
    OR lower(p.cmdline) LIKE '%compress-archive%'
    OR lower(p.cmdline) LIKE '%expand-archive%'
  )
  AND lower(p.cmdline) NOT LIKE '%program files\\winrar%'
  AND lower(p.cmdline) NOT LIKE '%program files\\7-zip%'
