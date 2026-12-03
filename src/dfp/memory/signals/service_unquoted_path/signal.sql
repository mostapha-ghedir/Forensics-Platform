SELECT s.owner_entity_id AS entity_id,
       'service ' || s.service_name || ' has an unquoted path with spaces: ' || s.binary_path AS summary,
       json_object('service', s.service_name, 'binary', s.binary_path) AS detail
FROM service s
WHERE s.owner_entity_id IS NOT NULL
  AND s.binary_path IS NOT NULL
  AND substr(s.binary_path, 1, 1) <> '"'
  AND regexp_matches(lower(s.binary_path), '^[a-z]:\\')
  AND position(' ' IN regexp_extract(lower(s.binary_path), '^([a-z]:\\.*?\.exe)', 1)) > 0
