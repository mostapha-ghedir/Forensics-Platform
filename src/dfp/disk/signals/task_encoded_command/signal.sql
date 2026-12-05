SELECT entity_id,
  'scheduled task runs obfuscated commands: ' || name AS summary,
  json_object('command', command, 'arguments', arguments) AS detail
FROM task_entry
WHERE (command IS NOT NULL
       AND regexp_matches(lower(command),
           'powershell.(-enc|encodedcommand|hidden|noprofile|bypass)|cmd.*/c|mshta|certutil|bitsadmin'))
   OR (arguments IS NOT NULL
       AND regexp_matches(lower(arguments),
           '(-enc|encodedcommand|frombase64string|iex|http://|https://|urlcache|/transfer)'))
