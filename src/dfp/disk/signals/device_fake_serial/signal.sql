SELECT entity_id, 'USB device with a Windows-generated serial: ' || serial AS summary,
  json_object('serial', serial, 'first_seen', first_seen) AS detail
FROM device_mount
WHERE serial LIKE '%&0'
