SELECT entity_id, 'bulk outbound transfer: ' || app_id || ' (' || bytes_sent ||
  ' bytes)' AS summary,
  json_object('app_id', app_id, 'bytes_sent', bytes_sent, 'time', time) AS detail
FROM srum_entry
WHERE bytes_sent >= 200 * 1024 * 1024
