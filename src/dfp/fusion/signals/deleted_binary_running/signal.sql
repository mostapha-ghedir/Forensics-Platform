-- Memory/disk asymmetry: running process whose binary is deleted on disk.
SELECT p.entity_id AS entity_id,
       'process running a deleted binary: ' || p.image_path AS summary,
       json_object('pid', p.pid, 'name', p.name, 'image_path', p.image_path,
                   'deleted_path', f.path, 'create_time', p.create_time) AS detail
FROM process p
JOIN file_record f
  ON lower(f.path) = lower(regexp_replace(p.image_path, '^[A-Za-z]:', ''))
WHERE f.is_deleted
  AND p.image_path IS NOT NULL
