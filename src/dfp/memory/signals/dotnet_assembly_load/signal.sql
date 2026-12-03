SELECT m.owner_entity_id AS entity_id,
       '.NET assembly loaded from memory (CLR header in private region): ' ||
       COALESCE(m.protection, 'unknown') || ' at 0x' || printf('%x', m.start_addr) AS summary,
       json_object(
         'start_addr', m.start_addr,
         'end_addr', m.end_addr,
         'protection', m.protection,
         'size', m.end_addr - m.start_addr,
         'clr_header', 'detected'
       ) AS detail
FROM memory_region m
WHERE m.protection IN ('PAGE_EXECUTE_READ', 'PAGE_EXECUTE_READWRITE', 'PAGE_READONLY', 'PAGE_READWRITE')
  AND m.is_private = 1
  AND (m.mapped_file IS NULL OR m.mapped_file = '')
  AND EXISTS (
    SELECT 1 FROM scan_hit s
    WHERE s.owner_entity_id = m.owner_entity_id
      AND (s.rule LIKE '%dotnet%' OR s.rule LIKE '%clr%' OR s.rule LIKE '%assembly%' OR s.rule LIKE '%csharp%')
  )
  AND NOT EXISTS (
    SELECT 1 FROM loaded_module lm
    WHERE lm.owner_entity_id = m.owner_entity_id
      AND lm.base_addr <= m.start_addr
      AND lm.base_addr + lm.size > m.start_addr
  )