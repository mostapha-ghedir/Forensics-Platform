WITH p AS (
  SELECT entity_id, pid, ppid, lower(name) AS lname,
         lower(regexp_extract(image_path, '[^\\]+$')) AS base, lower(image_path) AS path
  FROM process
),
base AS (
  SELECT p.pid, p.ppid, p.lname
  FROM p
  WHERE p.path LIKE '%:\users\%' AND p.path NOT LIKE '%:\windows\%'
    AND p.base IN (SELECT base FROM p WHERE path LIKE '%:\windows\%')
)
SELECT c.entity_id,
       lower(c.name) || ' (no path) is another instance of the user-folder ' || b.lname AS summary,
       json_object('pid', c.pid, 'ppid', c.ppid, 'masquerading_pid', b.pid) AS detail
FROM process c
JOIN base b ON lower(c.name) = b.lname AND c.ppid = b.ppid AND c.pid <> b.pid
WHERE c.image_path IS NULL
