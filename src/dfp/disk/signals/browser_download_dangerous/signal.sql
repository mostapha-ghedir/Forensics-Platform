SELECT entity_id, 'browser flagged a dangerous download' AS summary,
  json_object('url', url, 'target_path', target_path, 'danger_type', danger_type) AS detail
FROM browser_history
WHERE entry_kind = 'download' AND danger_type IS NOT NULL AND danger_type >= 3
