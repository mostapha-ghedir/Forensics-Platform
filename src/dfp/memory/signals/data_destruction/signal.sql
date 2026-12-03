SELECT p.entity_id AS entity_id,
       'data destruction: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%sdelete%'
    OR lower(p.cmdline) LIKE '%cipher /w%'
    OR lower(p.cmdline) LIKE '%del /f /s /q%'
    OR lower(p.cmdline) LIKE '%format c:%'
    OR lower(p.cmdline) LIKE '%rmdir /s /q%'
  )
