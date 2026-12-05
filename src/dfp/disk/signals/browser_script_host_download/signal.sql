SELECT entity_id, 'browser downloaded a suspicious container/shortcut: ' ||
  target_path AS summary,
  json_object('url', url, 'target_path', target_path) AS detail
FROM browser_history
WHERE entry_kind = 'download' AND target_path IS NOT NULL
  AND regexp_matches(lower(target_path), '\.(iso|img|vhd|vhdx|lnk|chm|hta|cpl|pif)(\.|$)')
