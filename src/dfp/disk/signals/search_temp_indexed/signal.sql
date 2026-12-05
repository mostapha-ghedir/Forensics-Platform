SELECT entity_id, 'Temp content was indexed: ' || coalesce(path, url) AS summary,
  json_object('url', url, 'crawl_time', crawl_time) AS detail
FROM search_entry
WHERE lower(coalesce(path, '')) LIKE '%\temp\%'
