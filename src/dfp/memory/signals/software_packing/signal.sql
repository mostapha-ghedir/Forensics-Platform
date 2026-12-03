SELECT p.entity_id AS entity_id,
       'packed executable: ' || p.image_path AS summary,
       json_object('image_path', p.image_path, 'pid', p.pid, 'cmdline', p.cmdline) AS detail
FROM process p
WHERE (
    lower(p.image_path) LIKE '%upx%'
    OR lower(p.image_path) LIKE '%packed%'
    OR lower(p.cmdline) LIKE '%upx%'
    OR lower(p.image_path) LIKE '%temp%upx%'
    OR lower(p.image_path) LIKE '%appdata%upx%'
  )
