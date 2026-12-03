SELECT p.entity_id,
       'masquerade name: ' || p.name || ' at ' || p.image_path AS summary,
       json_object(
         'process_name', p.name,
         'image_path', p.image_path,
         'pid', p.pid,
         'ppid', p.ppid
       ) AS detail
FROM process p
WHERE p.entity_id IS NOT NULL
  AND p.image_path IS NOT NULL
  AND p.image_path != ''
  AND lower(p.name) IN ('svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'smss.exe', 'taskhostw.exe', 'dllhost.exe', 'rundll32.exe', 'wmiprvse.exe', 'spoolsv.exe', 'wininit.exe', 'fontdrvhost.exe', 'dwm.exe', 'sihost.exe', 'taskhost.exe')
  AND (
    lower(p.image_path) NOT LIKE '%\windows\system32\%'
    AND lower(p.image_path) NOT LIKE '%\windows\syswow64\%'
    AND lower(p.image_path) NOT LIKE '%\windows\winsxs\%'
    AND lower(p.image_path) NOT LIKE '%\windows\servicing\%'
  )
  AND lower(p.image_path) NOT LIKE '%\windows\system32\wbem\%'
GROUP BY p.entity_id, p.name, p.image_path, p.pid, p.ppid

UNION ALL

SELECT r.owner_entity_id,
       'masquerade service: ' || r.value_data AS summary,
       json_object(
         'service_name', substr(r.key_path, length(r.key_path) - instr(reverse(r.key_path), '\\') + 2),
         'image_path', r.value_data,
         'type', 'service'
       ) AS detail
FROM registry_key r
JOIN process p ON p.entity_id = r.owner_entity_id
WHERE r.owner_entity_id IS NOT NULL
  AND r.key_path LIKE '%\Services\%'
  AND lower(r.value_name) = 'imagepath'
  AND r.value_data IS NOT NULL
  AND r.value_data != ''
  AND lower(r.value_data) NOT LIKE '%\windows\system32\%'
  AND lower(r.value_data) NOT LIKE '%\windows\syswow64\%'
  AND lower(r.value_data) NOT LIKE '%\windows\winsxs\%'
  AND lower(substr(r.value_data, instr(reverse(r.value_data), '\\') + 1)) IN ('svchost.exe', 'lsass.exe', 'csrss.exe', 'winlogon.exe', 'services.exe', 'smss.exe', 'taskhostw.exe', 'dllhost.exe', 'rundll32.exe', 'wmiprvse.exe', 'spoolsv.exe')
GROUP BY r.owner_entity_id, r.key_path, r.value_name, r.value_data, r.key_type