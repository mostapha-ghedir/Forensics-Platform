SELECT entity_id, 'amcache saw a Public-staged file: ' || path AS summary,
  json_object('path', path, 'sha1', sha1, 'link_time', link_time) AS detail
FROM amcache_entry
WHERE snapshot_id IS NULL AND lower(path) LIKE '%\users\public\%'
