SELECT s.entity_id,
  'search index remembers a deleted file: ' || coalesce(s.path, s.url) AS summary,
  json_object('url', s.url, 'path', s.path, 'crawl_time', s.crawl_time) AS detail
FROM search_entry s
WHERE s.path IS NOT NULL
  AND NOT EXISTS (
    SELECT 1 FROM file_record f
    WHERE f.snapshot_id IS NULL
      AND replace(lower(f.path), 'c:', '') = replace(lower(s.path), 'c:', ''))
