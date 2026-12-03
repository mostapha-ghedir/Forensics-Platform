SELECT p.entity_id AS entity_id,
       'masqueraded service: ' || p.name || ' at ' || p.image_path AS summary,
       json_object('name', p.name, 'image_path', p.image_path, 'pid', p.pid) AS detail
FROM process p
WHERE (
    lower(p.name) LIKE '%svchost%'
    OR lower(p.name) LIKE '%services.exe%'
    OR lower(p.name) LIKE '%lsass.exe%'
    OR lower(p.name) LIKE '%explorer.exe%'
    OR lower(p.name) LIKE '%winlogon.exe%'
    OR lower(p.name) LIKE '%smss.exe%'
    OR lower(p.name) LIKE '%csrss.exe%'
  )
  AND (
    lower(p.image_path) NOT LIKE '%windows\\system32\\%'
    AND lower(p.image_path) NOT LIKE '%windows\\syswow64\\%'
  )
