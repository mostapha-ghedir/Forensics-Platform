SELECT entity_id, 'long-running non-system app: ' || app_id AS summary,
  json_object('app_id', app_id, 'app_duration_ms', app_duration_ms, 'time',
              time) AS detail
FROM srum_entry
WHERE app_id IS NOT NULL AND app_duration_ms >= 3600 * 1000
  AND lower(app_id) LIKE '%\users\%'
