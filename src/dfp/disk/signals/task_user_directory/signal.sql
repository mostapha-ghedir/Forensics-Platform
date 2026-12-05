SELECT entity_id,
  'task launches a user-writable executable: ' || name AS summary,
  json_object('command', command, 'arguments', arguments) AS detail
FROM task_entry
WHERE (lower(coalesce(command, '') || ' ' || coalesce(arguments, '')) LIKE '%\users\%')
  AND (lower(coalesce(command, '') || ' ' || coalesce(arguments, ''))
       NOT LIKE '%\program files\%')
