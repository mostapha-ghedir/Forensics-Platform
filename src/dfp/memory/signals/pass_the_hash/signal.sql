SELECT p.entity_id AS entity_id,
       'pass-the-hash: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%/hash:%'
    OR lower(p.cmdline) LIKE '%ntlm%hash%'
    OR lower(p.cmdline) LIKE '%pass-the-hash%'
    OR lower(p.cmdline) LIKE '%pth%'
  )
