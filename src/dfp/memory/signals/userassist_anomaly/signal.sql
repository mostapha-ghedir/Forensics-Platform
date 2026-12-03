-- UserAssist entry for a binary executed from a user-writable location.
-- UserAssist records GUI program executions per user SID; entries in Temp/AppData
-- indicate a user ran a binary from a staging directory (malware delivery pattern).
SELECT u.entity_id AS entity_id,
       'userassist: binary executed from writable path: ' || u.app_name AS summary,
       json_object(
           'app_name',    u.app_name,
           'run_count',   u.run_count,
           'last_run',    CAST(u.last_run_time AS VARCHAR),
           'sid',         u.sid
       ) AS detail
FROM userassist u
WHERE u.entity_id IS NOT NULL
  AND u.app_name IS NOT NULL
  AND (
       lower(u.app_name) LIKE '%\temp\%'
    OR lower(u.app_name) LIKE '%\tmp\%'
    OR lower(u.app_name) LIKE '%\appdata\%'
    OR lower(u.app_name) LIKE '%\users\public\%'
    OR lower(u.app_name) LIKE '%\programdata\%'
  )
  AND lower(u.app_name) NOT LIKE '%\windows\%'
