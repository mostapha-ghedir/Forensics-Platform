SELECT m.owner_entity_id AS entity_id,
       'classic PE injection: malfind + hollowing correlation' AS summary,
       json_object(
         'malfind_hits', COUNT(DISTINCT m.start_vpn),
         'hollowing_notes', string_agg(DISTINCT COALESCE(h.note, ''), '; ')
       ) AS detail
FROM malfind_hit m
JOIN hollow_process h ON h.owner_entity_id = m.owner_entity_id
WHERE m.owner_entity_id IS NOT NULL
GROUP BY m.owner_entity_id