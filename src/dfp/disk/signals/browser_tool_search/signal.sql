SELECT entity_id, 'tooling search: ' || search_term AS summary,
  json_object('search_term', search_term, 'browser', browser) AS detail
FROM browser_history
WHERE entry_kind = 'search' AND search_term IS NOT NULL
  AND regexp_matches(lower(search_term), 'mimikatz|crackmap|cobalt|metasploit|'
  'bypass (av|defender)|disable (av|defender)|enable rdp|psexec|hashcat|'
  'lsass dump|ntds\.dit')
