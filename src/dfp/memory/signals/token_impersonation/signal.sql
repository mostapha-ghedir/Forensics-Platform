SELECT p.entity_id AS entity_id,
       'token impersonation: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%incognito%'
    OR lower(p.cmdline) LIKE '%token%impersonate%'
    OR lower(p.cmdline) LIKE '%steal_token%'
    OR lower(p.cmdline) LIKE '%rev2self%'
    OR lower(p.cmdline) LIKE '%impersonatetoken%'
  )
