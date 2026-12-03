-- Reflective DLL injection: malfind hit with MZ/PE header note in private memory.
-- Vol3 malfind sets note to contain "MZ" or "PE" when it finds a PE header.
-- Private memory (no file backing) with a PE header = reflective load.
SELECT m.owner_entity_id AS entity_id,
       'reflective DLL injection: PE header in private anonymous memory' AS summary,
       json_object(
           'start_vpn',      m.start_vpn,
           'protection',     m.protection,
           'private_memory', m.private_memory,
           'note',           m.note,
           'hits',           count(*)
       ) AS detail
FROM malfind_hit m
WHERE m.owner_entity_id IS NOT NULL
  AND m.private_memory = true
  AND m.note IS NOT NULL
  AND (lower(m.note) LIKE '%mz%' OR lower(m.note) LIKE '%pe%'
       OR lower(m.note) LIKE '%dos%' OR lower(m.note) LIKE '%this program%')
GROUP BY m.owner_entity_id, m.start_vpn, m.protection, m.private_memory, m.note
