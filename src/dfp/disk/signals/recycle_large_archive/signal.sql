SELECT entity_id, 'large archive recycled: ' || original_path AS summary,
  json_object('original_path', original_path, 'file_size', file_size,
              'deleted_time', deleted_time) AS detail
FROM recycle_item
WHERE file_size > 50 * 1024 * 1024
  AND regexp_matches(lower(coalesce(original_path, '')),
    '\.(zip|rar|7z|tar|gz|pst)(\.|$)')
