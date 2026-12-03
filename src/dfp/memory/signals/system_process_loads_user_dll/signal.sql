SELECT m.owner_entity_id AS entity_id,
       p.name || ' loaded ' || m.module_name || ' from a user-writable path: ' || m.path AS summary,
       json_object('process', p.name, 'dll', m.module_name, 'path', m.path) AS detail
FROM loaded_module m
JOIN process p ON p.entity_id = m.owner_entity_id
WHERE m.path IS NOT NULL
  AND lower(p.name) IN ('svchost.exe','lsass.exe','services.exe','winlogon.exe','csrss.exe','smss.exe','wininit.exe','spoolsv.exe','dwm.exe','taskhostw.exe')
  AND regexp_matches(lower(m.path), '\\(users\\public|windows\\temp|appdata\\local\\temp|downloads|perflogs|programdata)\\')
  AND NOT regexp_matches(lower(m.path), '\\programdata\\microsoft\\')
