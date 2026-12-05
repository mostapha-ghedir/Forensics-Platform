SELECT entity_id, 'large BITS transfer: ' || bytes_total || ' bytes to ' || local_path
  AS summary,
  json_object('remote_url', remote_url, 'local_path', local_path, 'bytes_total',
              bytes_total) AS detail
FROM bits_job
WHERE bytes_total >= 100 * 1024 * 1024
  AND lower(coalesce(local_path, '')) LIKE '%\users\%'
