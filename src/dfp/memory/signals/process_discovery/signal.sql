SELECT p.entity_id AS entity_id,
       'process discovery: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%tasklist%'
    OR lower(p.cmdline) LIKE '%wmic process%'
    OR lower(p.cmdline) LIKE '%get-process%'
    OR lower(p.cmdline) LIKE '%get-ciminstance%win32_process%'
    OR lower(p.cmdline) LIKE '%pslist%'
    OR lower(p.cmdline) LIKE '%psget%'
  )
  AND lower(p.cmdline) NOT LIKE '%windows\\system32\\tasklist.exe /v%'
