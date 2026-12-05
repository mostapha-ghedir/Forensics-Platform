-- USN journal: binary deleted while its process (in memory) was running.
SELECT p.entity_id AS entity_id,
  'binary deleted while its process was still running: '
    || coalesce(p.image_path, p.name) AS summary,
  json_object('pid', p.pid, 'image_path', p.image_path, 'deleted_name', u.name,
              'delete_time', u.timestamp, 'process_create', p.create_time) AS detail
FROM process p
JOIN usn_record u
  ON lower(u.name) = regexp_replace(lower(coalesce(p.image_path, p.name)), '^.*[\\/]', '')
WHERE u.reason_names LIKE '%FILE_DELETE%'
  AND u.timestamp IS NOT NULL AND p.create_time IS NOT NULL
  AND u.timestamp >= p.create_time
