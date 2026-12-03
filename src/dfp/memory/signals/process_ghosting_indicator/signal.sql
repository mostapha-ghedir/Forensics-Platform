SELECT g.owner_entity_id AS entity_id,
       'process ghosting indicator reported' AS summary,
       json_object('note', COALESCE(g.note, '')) AS detail
FROM ghost_process g
WHERE g.owner_entity_id IS NOT NULL
GROUP BY g.owner_entity_id, g.note
