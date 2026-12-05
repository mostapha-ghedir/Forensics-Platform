SELECT entity_id, 'obfuscated command in history: ' || command AS summary,
  json_object('command', command, 'kind', kind, 'source_path', source_path) AS detail
FROM command_history
WHERE regexp_matches(lower(command), 'encodedcommand|-enc\b|frombase64string|'
  'bxor|gz.*decode|certutil.*decode')
