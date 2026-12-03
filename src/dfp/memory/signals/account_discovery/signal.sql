SELECT p.entity_id AS entity_id,
       'account discovery: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%net user%'
    OR lower(p.cmdline) LIKE '%net localgroup%'
    OR lower(p.cmdline) LIKE '%net group%'
    OR lower(p.cmdline) LIKE '%dsquery user%'
    OR lower(p.cmdline) LIKE '%dsquery group%'
    OR lower(p.cmdline) LIKE '%get-localuser%'
    OR lower(p.cmdline) LIKE '%get-localgroupmember%'
    OR lower(p.cmdline) LIKE '%get-aduser%'
    OR lower(p.cmdline) LIKE '%quser%'
  )
