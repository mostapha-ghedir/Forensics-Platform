-- Running process whose binary does not exist on the disk image.
-- Disk paths carry no drive letter; memory image paths usually do.
SELECT p.entity_id AS entity_id,
       'process binary not present on disk: ' || p.image_path AS summary,
       json_object('pid', p.pid, 'name', p.name, 'image_path', p.image_path,
                   'create_time', p.create_time) AS detail
FROM process p
WHERE p.image_path IS NOT NULL
  AND p.image_path <> ''
  AND NOT EXISTS (
      SELECT 1 FROM file_record f
      WHERE lower(f.path) = lower(
          CASE WHEN p.image_path LIKE '_:%' THEN substring(p.image_path, 3)
               ELSE p.image_path END)
  )
