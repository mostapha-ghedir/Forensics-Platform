SELECT r.owner_entity_id AS entity_id,
       'accessibility/appcert/appinit: ' || r.key_path || '\\' || r.value_name || ' = ' || r.value_data AS summary,
       json_object(
         'key_path', r.key_path,
         'value_name', r.value_name,
         'value_data', r.value_data,
         'key_type', r.key_type
       ) AS detail
FROM registry_key r
JOIN process p ON p.entity_id = r.owner_entity_id
WHERE r.owner_entity_id IS NOT NULL
  AND (
    -- AppInit_DLLs (T1546.010) - key is ...\Windows, value_name is AppInit_DLLs
    (r.key_path LIKE '%\Windows' AND lower(r.value_name) = 'appinit_dlls')
    -- AppCert DLLs (T1546.009) - key is ...\Session Manager\AppCertDLLs, value_name is DLL path
    OR (r.key_path LIKE '%\Session Manager\AppCertDLLs' AND lower(r.value_name) LIKE '%.dll')
    -- Accessibility Features (T1546.008) - sticky keys, utilman, etc.
    OR (r.key_path LIKE '%\Accessibility\%' AND lower(r.value_name) IN ('debugger', 'application'))
    -- Additional accessibility targets commonly abused (IFEO Debugger on accessibility binaries)
    OR (r.key_path LIKE '%\Image File Execution Options\sethc.exe' AND lower(r.value_name) = 'debugger')
    OR (r.key_path LIKE '%\Image File Execution Options\utilman.exe' AND lower(r.value_name) = 'debugger')
    OR (r.key_path LIKE '%\Image File Execution Options\magnify.exe' AND lower(r.value_name) = 'debugger')
    OR (r.key_path LIKE '%\Image File Execution Options\narrator.exe' AND lower(r.value_name) = 'debugger')
    OR (r.key_path LIKE '%\Image File Execution Options\osk.exe' AND lower(r.value_name) = 'debugger')
    OR (r.key_path LIKE '%\Image File Execution Options\atbroker.exe' AND lower(r.value_name) = 'debugger')
    OR (r.key_path LIKE '%\Image File Execution Options\displayswitch.exe' AND lower(r.value_name) = 'debugger')
  )
  AND r.value_data IS NOT NULL
  AND r.value_data != ''
  AND (
    -- Exclude known legitimate accessibility tools
    lower(r.value_data) NOT LIKE '%\narrator.exe%'
    AND lower(r.value_data) NOT LIKE '%\magnify.exe%'
    AND lower(r.value_data) NOT LIKE '%\osk.exe%'
    AND lower(r.value_data) NOT LIKE '%\atbroker.exe%'
    AND lower(r.value_data) NOT LIKE '%\utilman.exe%'
    -- Exclude legitimate AppInit/AppCert usage (rare but possible)
    AND lower(r.value_data) NOT LIKE '%\windows\system32\%'
  )
GROUP BY r.owner_entity_id, r.key_path, r.value_name, r.value_data, r.key_type