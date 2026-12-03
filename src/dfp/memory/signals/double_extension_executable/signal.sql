SELECT entity_id,
       'double extension: ' || regexp_extract(image_path, '[^\\]+$') AS summary,
       json_object('image_path', image_path, 'pid', pid) AS detail
FROM process
WHERE image_path IS NOT NULL
  AND regexp_matches(lower(regexp_extract(image_path, '[^\\]+$')),
        '\.(pdf|docx?|xlsx?|pptx?|txt|jpe?g|png|gif|zip|rar|mp3|mp4)\.(exe|scr|com|bat|cmd|js|vbs)$')
