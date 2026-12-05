SELECT entity_id, 'browser downloaded an executable: ' || target_path AS summary,
  json_object('url', url, 'target_path', target_path, 'danger_type', danger_type) AS detail
FROM browser_history
WHERE entry_kind = 'download' AND target_path IS NOT NULL
  AND regexp_matches(lower(target_path), '\.(exe|dll|scr|js|vbs|ps1|jar|bat|cmd|hta|msi)(\.|$)')
