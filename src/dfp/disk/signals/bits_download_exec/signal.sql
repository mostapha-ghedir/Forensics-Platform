SELECT entity_id, 'BITS transfer from ' || remote_url || ' to ' || local_path AS summary,
  json_object('remote_url', remote_url, 'local_path', local_path, 'bytes_total',
              bytes_total, 'owner_sid', owner_sid, 'created_time', created_time) AS detail
FROM bits_job
WHERE remote_url IS NOT NULL AND local_path IS NOT NULL
  AND lower(local_path) LIKE '%\users\%'
