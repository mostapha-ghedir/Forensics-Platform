-- A live process holds an open handle to a deleted file.
SELECT f.entity_id AS entity_id,
  'process holds a handle to a deleted file: ' || f.path AS summary,
  json_object('path', f.path, 'handle_target', h.target_name,
              'owner_pid', h.owner_pid, 'handle_type', h.handle_type) AS detail
FROM handle h
JOIN file_record f
  ON f.path IS NOT NULL AND contains(lower(h.target_name), lower(f.path))
WHERE f.is_deleted AND h.target_name IS NOT NULL
