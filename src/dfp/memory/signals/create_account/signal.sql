SELECT p.entity_id AS entity_id,
       'create account: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%net user%/add%'
    OR lower(p.cmdline) LIKE '%net localgroup /add%'
    OR lower(p.cmdline) LIKE '%net group /add%'
    OR lower(p.cmdline) LIKE '%dsadd user%'
    OR lower(p.cmdline) LIKE '%new-localuser%'
    OR lower(p.cmdline) LIKE '%add-adgroupmember%'
  )
