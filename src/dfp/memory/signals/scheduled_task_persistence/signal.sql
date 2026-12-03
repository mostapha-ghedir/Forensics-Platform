SELECT t.owner_entity_id AS entity_id,
       'scheduled task: ' || t.task_name AS summary,
       json_object(
         'task_name', t.task_name,
         'task_path', t.task_path,
         'command', t.command,
         'author', t.author,
         'enabled', t.enabled
       ) AS detail
FROM scheduled_task t
JOIN process p ON p.entity_id = t.owner_entity_id
WHERE t.owner_entity_id IS NOT NULL
  AND (
    t.command LIKE '%powershell%' 
    OR t.command LIKE '%cmd.exe%'
    OR t.command LIKE '%wscript%'
    OR t.command LIKE '%cscript%'
    OR t.task_path LIKE '%\Temp\%'
    OR t.task_path LIKE '%\AppData\%'
  )
GROUP BY t.owner_entity_id, t.task_name, t.task_path, t.command, t.author, t.enabled