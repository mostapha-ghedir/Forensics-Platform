SELECT entity_id, 'USB device attached: ' || coalesce(serial, device_id) AS summary,
  json_object('source', source, 'serial', serial, 'first_seen', first_seen,
              'last_seen', last_seen) AS detail
FROM device_mount
WHERE kind = 'usb_storage' AND first_seen >= now() - INTERVAL 30 DAY
