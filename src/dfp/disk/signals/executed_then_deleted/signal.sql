-- Executable ran (prefetch proves execution) and was deleted (USN records).
WITH deleted AS (
  SELECT DISTINCT name FROM usn_record WHERE reason_names LIKE '%FILE_DELETE%'
)
SELECT p.entity_id,
  'executed then deleted: ' || p.filename
    || ' (ran ' || CAST(p.run_count AS VARCHAR) || 'x, last at '
    || CAST(p.last_run_time AS VARCHAR) || ')' AS summary,
  json_object('filename', p.filename, 'run_count', p.run_count,
              'last_run_time', p.last_run_time, 'deleted_name', d.name,
              'evidence', 'prefetch (execution) + USN journal (deletion)') AS detail
FROM prefetch_entry p
JOIN deleted d ON lower(d.name) = lower(p.filename)
