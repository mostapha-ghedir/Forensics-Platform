SELECT m.owner_entity_id AS entity_id,
       'unloaded kernel module: ' || m.module_name AS summary,
       json_object(
         'module_name', m.module_name,
         'base_addr', m.base_addr,
         'size', m.size,
         'path', m.path,
         'timestamp', m.timestamp
       ) AS detail
FROM kernel_module m
WHERE m.owner_entity_id IS NOT NULL
  AND m.is_unloaded = 1
  AND (
    -- Non-Microsoft module
    lower(m.module_name) NOT LIKE '%ntoskrnl%'
    AND lower(m.module_name) NOT LIKE '%hal%'
    AND lower(m.module_name) NOT LIKE '%kdcom%'
    AND lower(m.module_name) NOT LIKE '%mcupdate%'
    AND lower(m.module_name) NOT LIKE '%wdf01000%'
    AND lower(m.module_name) NOT LIKE '%ci%'
    AND lower(m.module_name) NOT LIKE '%ksec%'
    AND lower(m.path) NOT LIKE '%\\windows\\system32\\drivers\\%'
  )
GROUP BY m.owner_entity_id, m.module_name, m.base_addr, m.size, m.path, m.timestamp