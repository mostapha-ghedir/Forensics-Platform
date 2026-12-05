SELECT entity_id,
  'hidden ($-suffixed) local account: ' || name AS summary,
  json_object('name', name, 'rid', rid) AS detail
FROM sam_account
WHERE is_hidden = TRUE
