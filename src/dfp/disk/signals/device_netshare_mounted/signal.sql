SELECT entity_id, 'network share mounted: ' || mount_point AS summary,
  json_object('mount_point', mount_point, 'source', source, 'first_seen',
              first_seen) AS detail
FROM device_mount
WHERE kind = 'netshare'
