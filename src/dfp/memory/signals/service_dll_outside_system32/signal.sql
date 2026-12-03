SELECT s.owner_entity_id AS entity_id,
       'service ' || s.service_name || ' loads its DLL from outside the system folders: ' || s.service_dll AS summary,
       json_object('service', s.service_name, 'dll', s.service_dll) AS detail
FROM service s
WHERE s.owner_entity_id IS NOT NULL
  AND s.service_dll IS NOT NULL
  AND NOT regexp_matches(lower(s.service_dll), '^(%systemroot%|[a-z]:\\windows)\\(system32|syswow64|winsxs)\\')
  AND NOT regexp_matches(lower(s.service_dll), '^\\\\systemroot\\\\system32\\\\')
