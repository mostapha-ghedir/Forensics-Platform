-- Prefetch: known forensic/attack tooling was executed on this host.
SELECT entity_id,
  'forensic/attack tool executed (prefetch): ' || filename AS summary,
  json_object('filename', filename, 'run_count', run_count,
              'last_run_time', last_run_time, 'source_path', source_path) AS detail
FROM prefetch_entry
WHERE lower(filename) LIKE 'vssadmin%' OR lower(filename) LIKE 'wbadmin%'
   OR lower(filename) LIKE 'mimikatz%' OR lower(filename) LIKE 'psexec%'
   OR lower(filename) LIKE 'procdump%' OR lower(filename) LIKE 'rclone%'
   OR lower(filename) LIKE 'adfind%' OR lower(filename) LIKE 'sharphound%'
   OR lower(filename) LIKE 'seatbelt%' OR lower(filename) LIKE 'rubeus%'
   OR lower(filename) LIKE 'wmiexec%' OR lower(filename) LIKE 'ntdsutil%'
