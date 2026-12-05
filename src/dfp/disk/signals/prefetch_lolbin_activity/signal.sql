SELECT entity_id, 'proxy interpreter executed x' || run_count || ': ' || filename AS summary,
  json_object('filename', filename, 'run_count', run_count) AS detail
FROM prefetch_entry
WHERE regexp_matches(lower(filename),
  'mshta|wscript|cscript|installutil|regsvr32|atbroker|syncappvpublishingserver')
  AND run_count >= 3
