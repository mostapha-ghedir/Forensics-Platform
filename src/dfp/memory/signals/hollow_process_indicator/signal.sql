SELECT h.owner_entity_id AS entity_id,
       'hollowing indicator reported' AS summary,
       json_object('note', COALESCE(h.note, '')) AS detail
FROM hollow_process h
WHERE h.owner_entity_id IS NOT NULL
GROUP BY h.owner_entity_id, h.note
