SELECT COALESCE(mr.owner_entity_id, mr.entity_id) AS entity_id,
       'RWX memory region: ' || mr.start_addr || '-' || mr.end_addr AS summary,
       json_object(
         'owner_pid', mr.owner_pid,
         'start_addr', mr.start_addr,
         'end_addr', mr.end_addr,
         'protection', mr.protection,
         'is_private', mr.is_private,
         'mapped_file', mr.mapped_file
       ) AS detail
FROM memory_region mr
WHERE (
    upper(mr.protection) LIKE '%EXECUTE%READ%WRITE%'
    OR upper(mr.protection) LIKE '%PAGE_EXECUTE_READWRITE%'
  )
