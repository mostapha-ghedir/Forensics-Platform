SELECT p.entity_id AS entity_id,
       'windows cmd shell: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE lower(p.name) = 'cmd.exe'
  AND lower(p.cmdline) LIKE '%cmd.exe%'
