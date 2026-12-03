SELECT s.owner_entity_id AS entity_id,
       'service ' || s.service_name || ' runs from a user-writable path: ' || s.binary_path AS summary,
       json_object('service', s.service_name, 'binary', s.binary_path, 'state', s.state, 'start', s.start_type) AS detail
FROM service s
WHERE s.owner_entity_id IS NOT NULL
  AND s.binary_path IS NOT NULL
  AND regexp_matches(lower(s.binary_path), '\\(users|programdata|windows\\temp|temp|perflogs)\\')
  AND NOT regexp_matches(lower(s.binary_path), '\\programdata\\(microsoft|package cache)\\')
