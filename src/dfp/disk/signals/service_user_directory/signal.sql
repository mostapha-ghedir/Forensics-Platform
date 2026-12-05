SELECT entity_id,
  'service binary in a user-writable path: ' || name AS summary,
  json_object('name', name, 'image_path', image_path, 'start_type', start_type_name) AS detail
FROM service_entry
WHERE snapshot_id IS NULL
  AND image_path IS NOT NULL
  AND lower(image_path) LIKE '%\users\%'
  AND lower(image_path) NOT LIKE '%\program files\%'
