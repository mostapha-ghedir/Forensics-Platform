SELECT entity_id,
  'elevated task runs non-system code: ' || name AS summary,
  json_object('command', command, 'run_level', run_level) AS detail
FROM task_entry
WHERE run_level = 'HighestAvailable'
  AND lower(coalesce(command, '')) NOT LIKE '%\windows\%'
  AND lower(coalesce(command, '')) NOT LIKE '%\program files\%'
