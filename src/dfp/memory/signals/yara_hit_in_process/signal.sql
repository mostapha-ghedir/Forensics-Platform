SELECT s.owner_entity_id AS entity_id,
       'content rule matched: ' || string_agg(DISTINCT s.rule, ', ') AS summary,
       json_object('hits', count(*)) AS detail
FROM scan_hit s
WHERE s.owner_entity_id IS NOT NULL
GROUP BY s.owner_entity_id
