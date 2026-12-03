SELECT s.owner_entity_id AS entity_id,
       'SSDT hook: ' || s.function_name || ' -> ' || s.module_name AS summary,
       json_object(
         'hook_index', s.hook_index,
         'function_name', s.function_name,
         'hook_addr', s.hook_addr,
         'module_name', s.module_name,
         'is_hooked', s.is_hooked
       ) AS detail
FROM ssdt_hook s
WHERE s.owner_entity_id IS NOT NULL
  AND s.is_hooked = 1
GROUP BY s.owner_entity_id, s.hook_index, s.function_name, s.hook_addr, s.module_name, s.is_hooked