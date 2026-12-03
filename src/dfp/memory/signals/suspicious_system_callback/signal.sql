SELECT c.owner_entity_id AS entity_id,
       'suspicious callback: ' || c.callback_type || ' -> ' || c.module_name AS summary,
       json_object(
         'callback_type', c.callback_type,
         'callback_addr', c.callback_addr,
         'module_name', c.module_name,
         'callback_func', c.callback_func
       ) AS detail
FROM system_callback c
WHERE c.owner_entity_id IS NOT NULL
  AND (
    -- Callback from non-Microsoft module
    (c.module_name IS NOT NULL 
     AND lower(c.module_name) NOT LIKE '%ntoskrnl%'
     AND lower(c.module_name) NOT LIKE '%wdf01000%'
     AND lower(c.module_name) NOT LIKE '%hal%'
     AND lower(c.module_name) NOT LIKE '%ci%'
     AND lower(c.module_name) NOT LIKE '%ksec%'
     AND lower(c.module_name) NOT LIKE '%tm%'
     AND lower(c.module_name) NOT LIKE '%fltMgr%'
     AND lower(c.module_name) NOT LIKE '%fileinfo%')
    -- Callback pointing to suspicious address range (user space - kernel addresses typically > 0xFFFF080000000000)
    OR c.callback_addr < 140737488355328
  )
GROUP BY c.owner_entity_id, c.callback_type, c.callback_addr, c.module_name, c.callback_func