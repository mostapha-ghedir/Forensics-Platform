SELECT entity_id, 'persistence command typed: ' || command AS summary,
  json_object('command', command, 'kind', kind) AS detail
FROM command_history
WHERE regexp_matches(lower(command),
  'schtasks.*/create|sc.+(create|config)|reg.+(add).*run|netsh.*(add|persistence)|'
  'new-service|register-scheduledtask|installutil')
