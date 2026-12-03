SELECT p.entity_id AS entity_id,
       'virtualization/sandbox evasion: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%vbox%'
    OR lower(p.cmdline) LIKE '%vmware%'
    OR lower(p.cmdline) LIKE '%qemu%'
    OR lower(p.cmdline) LIKE '%virtualbox%'
    OR lower(p.cmdline) LIKE '%virtual pc%'
    OR lower(p.cmdline) LIKE '%sandbox%'
    OR lower(p.cmdline) LIKE '%analysis env%'
  )
