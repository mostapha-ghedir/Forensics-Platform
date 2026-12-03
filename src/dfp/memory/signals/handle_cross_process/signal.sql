SELECT COALESCE(h.owner_entity_id, h.entity_id) AS entity_id,
       'cross-process handle: owner ' || h.owner_pid || ' -> target ' || h.target_pid || ' (' || h.handle_type || ')' AS summary,
       json_object(
         'owner_pid', h.owner_pid,
         'target_pid', h.target_pid,
         'handle_type', h.handle_type,
         'granted_access', h.granted_access,
         'target_name', h.target_name
       ) AS detail
FROM handle h
WHERE h.target_pid IS NOT NULL
  AND h.owner_pid IS NOT NULL
  AND h.owner_pid != h.target_pid
  AND (
    h.granted_access = 2035711     -- PROCESS_ALL_ACCESS
    OR h.granted_access & 16 = 16  -- VM_READ
    OR h.granted_access & 32 = 32  -- VM_WRITE
    OR h.granted_access & 128 = 128 -- VM_OPERATION
  )
  AND h.handle_type IN ('Process', 'Thread', 'Section', 'Event', 'Mutant')
