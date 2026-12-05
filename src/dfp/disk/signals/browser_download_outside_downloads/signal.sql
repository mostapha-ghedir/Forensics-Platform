SELECT entity_id, 'executable download placed outside Downloads: ' || target_path AS
  summary,
  json_object('url', url, 'target_path', target_path) AS detail
FROM browser_history
WHERE entry_kind = 'download' AND target_path IS NOT NULL
  AND lower(target_path) NOT LIKE '%\downloads%'
  AND regexp_matches(lower(target_path), '\.(exe|dll|scr|ps1|bat|js|vbs|hta|jar|msi)(\.|$)')
