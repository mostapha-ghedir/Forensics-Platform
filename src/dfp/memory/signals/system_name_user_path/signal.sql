WITH p AS (
  SELECT entity_id, pid,
         lower(regexp_extract(image_path, '[^\\]+$')) AS base,
         lower(image_path) AS path
  FROM process
  WHERE image_path IS NOT NULL
),
legit AS (
  SELECT DISTINCT base FROM p WHERE path LIKE '%:\windows\%'
)
SELECT p.entity_id AS entity_id,
       p.base || ' also runs from ' || p.path AS summary,
       json_object('image_name', p.base, 'path', p.path, 'pid', p.pid,
                   'legitimate_copy_running', true) AS detail
FROM p
JOIN legit l ON l.base = p.base
WHERE (p.path LIKE '%:\users\%' OR p.path LIKE '%\temp\%' OR p.path LIKE '%\programdata\%'
       OR p.path LIKE '%\appdata\%')
  AND p.path NOT LIKE '%:\windows\%'
