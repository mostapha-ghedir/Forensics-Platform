SELECT m.owner_entity_id AS entity_id,
       m.module_name || ' loaded from outside the system folders: ' || m.path AS summary,
       json_object('dll', m.module_name, 'path', m.path) AS detail
FROM loaded_module m
WHERE m.path IS NOT NULL
  AND lower(m.module_name) IN ('ntdll.dll','kernel32.dll','kernelbase.dll','user32.dll','advapi32.dll','ws2_32.dll','wininet.dll','winhttp.dll','crypt32.dll','secur32.dll','combase.dll','rpcrt4.dll')
  AND NOT regexp_matches(lower(m.path), '^([a-z]:\\windows|\\systemroot|%systemroot%)\\(system32|syswow64|winsxs)\\')
