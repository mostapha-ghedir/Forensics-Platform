SELECT entity_id,
  'armed but never-used account: ' || name AS summary,
  json_object('name', name, 'rid', rid, 'password_last_set', password_last_set) AS detail
FROM sam_account
WHERE rid >= 1000 AND account_type = 'user'
  AND last_login IS NULL
  AND password_last_set IS NOT NULL
  AND password_last_set >= now() - INTERVAL 60 DAY
