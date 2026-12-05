SELECT entity_id, 'first execution was recent: ' || filename AS summary,
  json_object('filename', filename, 'run_count', run_count, 'last_run_time',
              last_run_time) AS detail
FROM prefetch_entry
WHERE run_count = 1 AND last_run_time >= now() - INTERVAL 14 DAY
