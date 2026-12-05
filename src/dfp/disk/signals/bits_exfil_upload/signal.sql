SELECT entity_id, 'BITS upload staging: ' || local_path || ' -> ' || remote_url AS summary,
  json_object('remote_url', remote_url, 'local_path', local_path, 'bytes_total',
              bytes_total) AS detail
FROM bits_job
WHERE remote_url IS NOT NULL AND local_path IS NOT NULL
  AND regexp_matches(lower(local_path),
    '\.(zip|rar|7z|tar|gz|csv|xlsx?|sql|pst)(\.|$)')
