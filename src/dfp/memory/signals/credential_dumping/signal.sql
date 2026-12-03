SELECT p.entity_id AS entity_id,
       'credential dumping: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%procdump%'
    OR lower(p.cmdline) LIKE '%comsvcs.dll%'
    OR lower(p.cmdline) LIKE '%minidump%'
    OR lower(p.cmdline) LIKE '%lsass%'
    OR lower(p.cmdline) LIKE '%vssadmin delete shadows%'
    OR lower(p.cmdline) LIKE '%ntds.dit%'
    OR lower(p.cmdline) LIKE '%ntdsutil%'
    OR lower(p.cmdline) LIKE '%rundll32%comsvcs%'
    OR lower(p.cmdline) LIKE '%sekurlsa%'
    OR lower(p.cmdline) LIKE '%mimikatz%'
  )
