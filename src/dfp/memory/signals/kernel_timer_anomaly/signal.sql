SELECT COALESCE(kt.owner_entity_id, kt.entity_id) AS entity_id,
       'kernel timer anomaly: ' || kt.timer_type || ' DPC=' || kt.dpc_routine AS summary,
       json_object(
         'owner_pid', kt.owner_pid,
         'timer_type', kt.timer_type,
         'due_time', kt.due_time,
         'period', kt.period,
         'dpc_routine', kt.dpc_routine,
         'module_name', kt.module_name
       ) AS detail
FROM kernel_timer kt
WHERE kt.dpc_routine IS NOT NULL
  AND kt.module_name IS NOT NULL
  AND lower(kt.module_name) NOT LIKE '%ntoskrnl%'
  AND lower(kt.module_name) NOT LIKE '%win32k%'
  AND lower(kt.module_name) NOT LIKE '%hal%'
