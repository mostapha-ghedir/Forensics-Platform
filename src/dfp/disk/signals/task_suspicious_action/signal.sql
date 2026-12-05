-- Scheduled task launching from a user-writable path or obfuscated PowerShell.
SELECT entity_id,
  'suspicious scheduled task action: ' || coalesce(command, '') AS summary,
  json_object('name', name, 'command', command, 'arguments', arguments,
              'action_type', action_type, 'run_level', run_level) AS detail
FROM task_entry
WHERE (lower(coalesce(command, '')) LIKE '%powershell%'
        AND (lower(coalesce(arguments, '')) LIKE '%-enc%'
             OR lower(coalesce(arguments, '')) LIKE '%hidden%'
             OR lower(coalesce(arguments, '')) LIKE '%iex%'
             OR lower(coalesce(arguments, '')) LIKE '%downloadstring%'))
   OR lower(coalesce(command, '')) LIKE '%\users\%'
   OR lower(coalesce(command, '')) LIKE '%\programdata%'
   OR lower(coalesce(command, '')) LIKE '%\temp%'
