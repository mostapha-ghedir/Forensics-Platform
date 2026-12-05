SELECT entity_id,
  'recent password reset on ' || name AS summary,
  json_object('name', name, 'rid', rid, 'password_last_set', password_last_set) AS detail
FROM sam_account
WHERE rid < 1000 AND name NOT IN ('Guest')
  AND password_last_set >= now() - INTERVAL 30 DAY
