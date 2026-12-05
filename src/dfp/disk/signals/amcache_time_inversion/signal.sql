SELECT entity_id, 'link time predates compile time: ' || path AS summary,
  json_object('path', path, 'link_time', link_time, 'compile_time', compile_time) AS
  detail
FROM amcache_entry
WHERE link_time IS NOT NULL AND compile_time IS NOT NULL
  AND link_time < compile_time - INTERVAL 1 DAY
