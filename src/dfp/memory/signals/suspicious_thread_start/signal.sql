SELECT t.owner_entity_id AS entity_id,
       count(*) || ' suspicious thread(s)' AS summary,
       json_object('threads', count(*)) AS detail
FROM suspicious_thread t
WHERE t.owner_entity_id IS NOT NULL
GROUP BY t.owner_entity_id
