SELECT entity_id, 'download from a transfer/paste site: ' || url AS summary,
  json_object('url', url, 'target_path', target_path) AS detail
FROM browser_history
WHERE regexp_matches(lower(url), 'transfersh|anonfiles|gofile|filebin|paste\.ee|'
  'ghostbin|justpaste|hastebin|termbin|0x0\.st|bash\.\st|catbox|mega\.nz/file')
  AND entry_kind IN ('download', 'visit')
