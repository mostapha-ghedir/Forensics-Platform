SELECT entity_id, 'visited a raw IP / odd port URL: ' || url AS summary,
  json_object('url', url, 'browser', browser) AS detail
FROM browser_history
WHERE url ~ '^https?://[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+'
   OR (url ~ '^https?://[^/]+:[0-9]+' AND NOT url ~ ':(80|443)(/|$|\?)')
