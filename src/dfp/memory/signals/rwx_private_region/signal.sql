SELECT r.owner_entity_id AS entity_id,
       count(*) || ' private RWX region(s)' AS summary,
       json_object('regions', count(*), 'first_start', min(r.start_addr)) AS detail
FROM memory_region r
WHERE r.protection = 'PAGE_EXECUTE_READWRITE' AND r.is_private AND r.mapped_file IS NULL
  AND r.owner_entity_id IS NOT NULL
GROUP BY r.owner_entity_id
