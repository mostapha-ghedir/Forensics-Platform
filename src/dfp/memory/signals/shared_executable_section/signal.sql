-- Shared executable section: non-private executable memory without module entry
-- Indicates section-based injection, process doppelgänging, or ghosting
SELECT m.owner_entity_id AS entity_id,
       'Shared executable section (no module): ' ||
       COALESCE(m.mapped_file, 'section') || ' ' ||
       COALESCE(m.protection, 'unknown') || ' at 0x' || printf('%x', m.start_addr) AS summary,
       json_object(
         'start_addr', m.start_addr,
         'end_addr', m.end_addr,
         'protection', m.protection,
         'size', m.end_addr - m.start_addr,
         'is_private', m.is_private,
         'mapped_file', COALESCE(m.mapped_file, ''),
         'module_backed', CASE WHEN lm.owner_entity_id IS NOT NULL THEN 1 ELSE 0 END
       ) AS detail
FROM memory_region m
LEFT JOIN loaded_module lm ON lm.owner_entity_id = m.owner_entity_id
  AND lm.base_addr <= m.start_addr
  AND lm.base_addr + lm.size > m.start_addr
WHERE m.is_private = 0
  AND m.mapped_file IS NOT NULL
  AND m.mapped_file != ''
  AND m.protection IN ('PAGE_EXECUTE_READ', 'PAGE_EXECUTE_READWRITE', 'PAGE_EXECUTE_WRITECOPY', 'PAGE_EXECUTE')
  AND lm.owner_entity_id IS NULL
