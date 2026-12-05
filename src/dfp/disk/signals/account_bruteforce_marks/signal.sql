SELECT entity_id,
  'failed-logon marks on ' || name || ': ' || failed_count AS summary,
  json_object('name', name, 'failed_count', failed_count,
              'last_failed_login', last_failed_login) AS detail
FROM sam_account
WHERE failed_count >= 5
