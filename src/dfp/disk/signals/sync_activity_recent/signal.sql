SELECT entity_id, 'recent cloud sync activity: ' || client AS summary,
  json_object('client', client, 'sync_root', sync_root, 'last_activity',
              last_activity) AS detail
FROM sync_trace
WHERE last_activity >= now() - INTERVAL 7 DAY
  AND lower(coalesce(sync_root, '')) LIKE '%\users\%'
