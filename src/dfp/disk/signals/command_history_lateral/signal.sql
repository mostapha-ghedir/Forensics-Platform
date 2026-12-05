SELECT entity_id, 'remote-execution command typed: ' || command AS summary,
  json_object('command', command) AS detail
FROM command_history
WHERE regexp_matches(lower(command), 'psexec.*\\\\|wmic.*/node:|winrs.*-r:|'
  'invoke-command.*-computername|enter-pssession|\\\\.*\$\s|ssh .*@|'
  'copy.*\\\\.*\$\s|net use.*\\\\')
