-- RW->RX transition: private executable memory with malfind/scan correlation
-- and no module backing. This captures the post-VirtualProtect state where
-- shellcode has been written (RW) and flipped to RX for execution.
SELECT m.owner_entity_id AS entity_id,
       'RW->RX transition candidate: ' ||
       COALESCE(m.protection, 'unknown') || ' at 0x' || printf('%x', m.start_addr) ||
       ' size=' || (m.end_addr - m.start_addr) AS summary,
       json_object(
         'start_addr', m.start_addr,
         'end_addr', m.end_addr,
         'protection', m.protection,
         'size', m.end_addr - m.start_addr,
         'is_private', m.is_private,
         'mapped_file', COALESCE(m.mapped_file, ''),
         'malfind_correlated', CASE WHEN mh.owner_entity_id IS NOT NULL THEN 1 ELSE 0 END,
         'scan_correlated', CASE WHEN s.owner_entity_id IS NOT NULL THEN 1 ELSE 0 END
       ) AS detail
FROM memory_region m
LEFT JOIN malfind_hit mh ON mh.owner_entity_id = m.owner_entity_id
  AND mh.start_vpn <= m.end_addr AND mh.end_vpn >= m.start_addr
LEFT JOIN scan_hit s ON s.owner_entity_id = m.owner_entity_id
WHERE m.is_private = 1
  AND (m.mapped_file IS NULL OR m.mapped_file = '')
  AND m.protection IN ('PAGE_EXECUTE_READ', 'PAGE_EXECUTE_READWRITE', 'PAGE_EXECUTE_WRITECOPY')
  AND (mh.owner_entity_id IS NOT NULL OR s.owner_entity_id IS NOT NULL)
  AND NOT EXISTS (
    SELECT 1 FROM loaded_module lm
    WHERE lm.owner_entity_id = m.owner_entity_id
      AND lm.base_addr <= m.start_addr
      AND lm.base_addr + lm.size > m.start_addr
  )
