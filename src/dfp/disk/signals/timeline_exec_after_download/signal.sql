WITH dl AS (
  SELECT entity_id, time, regexp_extract(summary, '[^ ]+\.(exe|js|vbs|ps1|bat|hta|jar|msi|scr)',
    1, 'i') AS fname
  FROM timeline_event
  WHERE event_kind = 'browser_download' AND time IS NOT NULL
),
ex AS (
  SELECT time, regexp_extract(summary, '[^ \\]+\.(exe|js|vbs|ps1|bat|hta|jar|msi|scr)',
    1, 'i') AS fname
  FROM timeline_event
  WHERE event_kind IN ('program_run', 'app_crash', 'shell_command')
    AND time IS NOT NULL
)
SELECT dl.entity_id, 'download then execution: ' || dl.fname AS summary,
  json_object('file', dl.fname, 'download_time', dl.time, 'exec_time', ex.time) AS detail
FROM dl JOIN ex ON lower(ex.fname) = lower(dl.fname)
  AND ex.time >= dl.time AND ex.time <= dl.time + INTERVAL 1 HOUR
