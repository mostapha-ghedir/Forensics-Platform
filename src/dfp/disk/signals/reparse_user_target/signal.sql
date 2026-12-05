SELECT entity_id, 'reparse point redirects to user space: ' || target_path AS summary,
  json_object('path', path, 'tag_name', tag_name, 'target_path', target_path) AS detail
FROM reparse_point
WHERE target_path IS NOT NULL
  AND (lower(target_path) LIKE '%\users\%' OR target_path LIKE '%\\\\%')
  AND lower(coalesce(path, '')) NOT LIKE '%\users\%'
