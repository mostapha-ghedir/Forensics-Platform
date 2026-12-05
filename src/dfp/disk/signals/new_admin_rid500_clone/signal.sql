SELECT entity_id,
  'local account present: ' || name || ' (rid ' || rid || ')' AS summary,
  json_object('name', name, 'rid', rid, 'disabled', is_disabled,
              'password_last_set', password_last_set) AS detail
FROM sam_account
WHERE rid >= 1000 AND account_type = 'user'
