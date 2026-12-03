SELECT p.entity_id AS entity_id,
       'credential password stores: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%login data%'
    OR lower(p.cmdline) LIKE '%cookies%'
    OR lower(p.cmdline) LIKE '%web data%'
    OR lower(p.cmdline) LIKE '%credential manager%'
    OR lower(p.cmdline) LIKE '%vault%'
    OR lower(p.cmdline) LIKE '%keystore%'
    OR lower(p.cmdline) LIKE '%keychain%'
    OR lower(p.cmdline) LIKE '%password store%'
    OR lower(p.cmdline) LIKE '%lastpass%'
    OR lower(p.cmdline) LIKE '%1password%'
  )
