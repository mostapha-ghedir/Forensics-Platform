WITH ex AS (
  SELECT entity_id, time, regexp_extract(summary, '[^ \\]+\.(exe|dll|ps1|bat|js|vbs|hta|jar|scr)',
    1, 'i') AS fname
  FROM timeline_event
  WHERE event_kind = 'program_run' AND time IS NOT NULL
),
dl AS (
  SELECT time, regexp_extract(summary, '[^ \\(]+\.(exe|dll|ps1|bat|js|vbs|hta|jar|scr)',
    1, 'i') AS fname
  FROM timeline_event
  WHERE event_kind IN ('file_deleted', 'file_recycled', 'file_deleted (USN)')
    AND time IS NOT NULL
)
SELECT ex.entity_id, 'ran then deleted: ' || ex.fname AS summary,
  json_object('file', ex.fname, 'exec_time', ex.time, 'delete_time', dl.time) AS detail
FROM ex JOIN dl ON lower(dl.fname) = lower(ex.fname)
  AND dl.time >= ex.time AND dl.time <= ex.time + INTERVAL 6 HOUR
