SELECT entity_id,
  'recently installed auto-start service: ' || name AS summary,
  json_object('name', name, 'last_write', last_write, 'start_type', start_type_name) AS detail
FROM service_entry
WHERE snapshot_id IS NULL
  AND start_type IN (0, 1, 2)
  AND last_write >= now() - INTERVAL 30 DAY
