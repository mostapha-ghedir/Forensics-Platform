-- Injector process: holds PROCESS_ALL_ACCESS or PROCESS_VM_WRITE handle to a victim
-- process that also has malfind hits. The injector's entity_id is flagged.
-- PROCESS_ALL_ACCESS = 0x1FFFFF (2097151), PROCESS_VM_WRITE = 0x0020 (32).
-- We flag the INJECTOR (handle owner), not the victim.
SELECT h.owner_entity_id AS entity_id,
       'injection handle: ' || p_owner.name || ' -> ' || p_victim.name
           || ' (access=0x' || printf('%X', h.granted_access) || ') + malfind in victim' AS summary,
       json_object(
           'injector',       p_owner.name,
           'injector_pid',   p_owner.pid,
           'victim',         p_victim.name,
           'victim_pid',     p_victim.pid,
           'granted_access', h.granted_access,
           'malfind_hits',   COUNT(m.entity_id)
       ) AS detail
FROM handle h
JOIN process p_owner  ON p_owner.entity_id  = h.owner_entity_id
JOIN process p_victim ON p_victim.entity_id = h.target_name
         OR (h.handle_type = 'Process'
             AND lower(h.target_name) LIKE '%pid ' || p_victim.pid || '%')
JOIN malfind_hit m    ON m.owner_entity_id  = p_victim.entity_id
WHERE h.owner_entity_id IS NOT NULL
  AND h.handle_type = 'Process'
  AND (h.granted_access = 2097151          -- PROCESS_ALL_ACCESS
    OR (h.granted_access & 32) = 32)       -- PROCESS_VM_WRITE
  AND p_owner.entity_id != p_victim.entity_id
GROUP BY h.owner_entity_id, p_owner.name, p_owner.pid, p_victim.name, p_victim.pid, h.granted_access
