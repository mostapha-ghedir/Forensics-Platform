SELECT p.entity_id, 'prefetch binary missing from disk: ' || p.filename AS summary,
  json_object('filename', p.filename, 'last_run_time', p.last_run_time,
              'run_count', p.run_count) AS detail
FROM prefetch_entry p
WHERE lower(p.filename) NOT IN (SELECT lower(f.name) FROM file_record f
  WHERE f.snapshot_id IS NULL AND f.name IS NOT NULL)
