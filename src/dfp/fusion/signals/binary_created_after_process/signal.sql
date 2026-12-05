-- Disk file created after the process that runs it started.
SELECT p.entity_id AS entity_id,
       'binary created after process start: ' || p.image_path AS summary,
       json_object('pid', p.pid, 'name', p.name, 'image_path', p.image_path,
                   'process_create', p.create_time, 'file_crtime', f.crtime) AS detail
FROM process p
JOIN file_record f
  ON lower(f.path) = lower(regexp_replace(p.image_path, '^[A-Za-z]:', ''))
WHERE f.crtime IS NOT NULL
  AND p.create_time IS NOT NULL
  AND f.crtime > p.create_time + INTERVAL 10 MINUTE
