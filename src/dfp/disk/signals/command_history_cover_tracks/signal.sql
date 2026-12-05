SELECT entity_id, 'evidence-destruction command typed: ' || command AS summary,
  json_object('command', command, 'kind', kind) AS detail
FROM command_history
WHERE regexp_matches(lower(command), 'wevtutil +cl |vssadmin +delete +shadows|'
  'bcdedit +set +(recoveryenabled|bootstatuspolicy)|cipher +/w|'
  'remove-item.*-force|del +/f|rm +-rf|rmdir +/s|clear-eventlog|'
  'stop-service.*(windefend|sysmon)')
