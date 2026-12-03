-- Process with a trusted system-process name but running from a non-standard path
-- (Temp, AppData, Users\Public, ProgramData). Masquerading as a trusted binary.
SELECT p.entity_id AS entity_id,
       'masquerading: ' || p.name || ' from ' || p.image_path AS summary,
       json_object(
         'name', p.name,
         'pid', p.pid,
         'ppid', p.ppid,
         'image_path', p.image_path,
         'cmdline', p.cmdline
       ) AS detail
FROM process p
WHERE p.entity_id IS NOT NULL
  AND lower(p.name) IN (
    'svchost.exe', 'lsass.exe', 'services.exe', 'winlogon.exe', 'csrss.exe',
    'explorer.exe', 'spoolsv.exe', 'wininit.exe', 'taskhost.exe', 'dllhost.exe'
  )
  AND p.image_path IS NOT NULL
  AND (
    lower(p.image_path) LIKE '%\temp\%'
    OR lower(p.image_path) LIKE '%\appdata\%'
    OR lower(p.image_path) LIKE '%\users\public\%'
    OR lower(p.image_path) LIKE '%\programdata\%'
  )
  -- Not in legitimate system directories
  AND lower(p.image_path) NOT LIKE '%\windows\system32\%'
  AND lower(p.image_path) NOT LIKE '%\windows\syswow64\%'
GROUP BY p.entity_id, p.name, p.pid, p.ppid, p.image_path, p.cmdline
