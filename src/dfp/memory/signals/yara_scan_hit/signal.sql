SELECT COALESCE(sh.owner_entity_id, sh.entity_id) AS entity_id,
       'YARA scan hit: ' || sh.rule || ' at offset ' || sh.offset AS summary,
       json_object(
         'owner_pid', sh.owner_pid,
         'rule', sh.rule,
         'offset', sh.offset
       ) AS detail
FROM scan_hit sh
WHERE sh.rule IS NOT NULL
  AND sh.rule != ''
