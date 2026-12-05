SELECT entity_id, 'archive command typed: ' || command AS summary,
  json_object('command', command, 'kind', kind, 'command_time', command_time) AS detail
FROM command_history
WHERE regexp_matches(lower(command),
  'compress-archive|7z +a |rar +a |zip +-r |tar +(c|z|czf|czvf|cvf) |makecab')
