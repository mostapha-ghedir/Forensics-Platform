SELECT entity_id, 'removable-drive path in dialog history: ' || path AS summary,
  json_object('kind', kind, 'path', path) AS detail
FROM mru_entry
WHERE regexp_matches(coalesce(path, ''), '^[D-Z]:[\\/]')
