SELECT entity_id, 'recently used attack artifact: ' || path AS summary,
  json_object('kind', kind, 'path', path, 'ordinal', ordinal) AS detail
FROM mru_entry
WHERE regexp_matches(lower(coalesce(path, '')), 'mimikatz|secretsdump|hashdump|lsass.*\.dmp|'
  '\.dcc2$|hashcat|ntds\.dit|pwdump|sam$|system$|beacon|\.(ppx|pot)$')
