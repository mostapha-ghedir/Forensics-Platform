SELECT p.entity_id AS entity_id,
       'account manipulation: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%net user%/del%'
    OR lower(p.cmdline) LIKE '%net localgroup /del%'
    OR lower(p.cmdline) LIKE '%net group /del%'
    OR lower(p.cmdline) LIKE '%dsmod user%'
    OR lower(p.cmdline) LIKE '%remove-localuser%'
    OR lower(p.cmdline) LIKE '%remove-adgroupmember%'
    OR lower(p.cmdline) LIKE '%net user /active:no%'
    OR lower(p.cmdline) LIKE '%lusrmgr.msc%'
  )
