SELECT entity_id,
  'index saw a staged archive: ' || coalesce(path, url) AS summary,
  json_object('url', url, 'path', path, 'crawl_time', crawl_time) AS detail
FROM search_entry
WHERE lower(coalesce(path, '')) LIKE '%\users\%'
  AND regexp_matches(lower(coalesce(path, url)), '\.(zip|rar|7z|tar|gz|csv|sql)(\.|$)')
