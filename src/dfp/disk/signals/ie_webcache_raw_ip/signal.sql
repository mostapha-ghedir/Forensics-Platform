SELECT entity_id, 'IE visited a raw IP: ' || url AS summary,
  json_object('url', url, 'visit_time', visit_time) AS detail
FROM browser_history
WHERE browser = 'ie'
  AND url ~ '^https?://[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'
