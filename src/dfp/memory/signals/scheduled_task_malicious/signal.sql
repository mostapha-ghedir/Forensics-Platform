SELECT COALESCE(st.owner_entity_id, st.entity_id) AS entity_id,
       'malicious scheduled task: ' || st.task_name || ' -> ' || st.command AS summary,
       json_object(
         'owner_pid', st.owner_pid,
         'task_name', st.task_name,
         'task_path', st.task_path,
         'command', st.command,
         'author', st.author,
         'enabled', st.enabled
       ) AS detail
FROM scheduled_task st
WHERE st.enabled = true
  AND (
    lower(st.command) LIKE '%temp%'
    OR lower(st.command) LIKE '%appdata%'
    OR lower(st.command) LIKE '%powershell%'
    OR lower(st.command) LIKE '%cmd.exe%'
    OR lower(st.task_name) LIKE '%update%'
    OR lower(st.task_name) LIKE '%system%'
    OR lower(st.command) LIKE '%\\users\\%'
  )
  AND lower(st.command) NOT LIKE '%\\windows\\system32\\%'
  AND lower(st.command) NOT LIKE '%\\program files\\%'
  AND lower(st.task_name) NOT LIKE '%googleupdate%'
  AND lower(st.task_name) NOT LIKE '%chrome%'
  AND lower(st.task_name) NOT LIKE '%edge%'
  AND lower(st.task_name) NOT LIKE '%firefox%'
