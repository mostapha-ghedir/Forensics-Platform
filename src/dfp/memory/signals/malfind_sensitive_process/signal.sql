SELECT m.owner_entity_id AS entity_id,
       'malfind hit in sensitive process: ' || p.name AS summary,
       json_object(
         'process_name', p.name,
         'pid', p.pid,
         'malfind_hits', COUNT(*),
         'protections', string_agg(DISTINCT COALESCE(m.protection, '?'), ', '),
         'notes', string_agg(DISTINCT COALESCE(m.note, ''), '; ')
       ) AS detail
FROM malfind_hit m
JOIN process p ON p.entity_id = m.owner_entity_id
WHERE m.owner_entity_id IS NOT NULL
  AND LOWER(p.name) IN ('lsass.exe', 'winlogon.exe', 'services.exe', 'csrss.exe', 'smss.exe', 'system')
GROUP BY m.owner_entity_id, p.name, p.pid