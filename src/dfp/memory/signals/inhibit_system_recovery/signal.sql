SELECT p.entity_id AS entity_id,
       'inhibit system recovery: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%vssadmin delete shadows%'
    OR lower(p.cmdline) LIKE '%vssadmin delete%'
    OR lower(p.cmdline) LIKE '%bcdedit /set%recoveryenabled%no%'
    OR lower(p.cmdline) LIKE '%wmic shadowcopy delete%'
    OR lower(p.cmdline) LIKE '%wbadmin delete%'
  )
