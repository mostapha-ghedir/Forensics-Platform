SELECT entity_id, 'download cradle typed: ' || command AS summary,
  json_object('command', command, 'kind', kind) AS detail
FROM command_history
WHERE regexp_matches(lower(command), 'downloadstring|invoke-webrequest|iwr\b|wget|curl.*\||'
  'net\.webclient|urlcache|bitsadmin.*transfer|invoke-expression.*http')
