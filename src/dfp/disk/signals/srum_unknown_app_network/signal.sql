SELECT entity_id, 'unknown app network usage: ' || app_id AS summary,
  json_object('app_id', app_id, 'bytes_sent', bytes_sent, 'bytes_received',
              bytes_received, 'time', time) AS detail
FROM srum_entry
WHERE app_id IS NOT NULL AND (bytes_sent > 0 OR bytes_received > 0)
  AND lower(app_id) LIKE '%\users\%'
  AND lower(app_id) NOT LIKE '%\program files\%'
