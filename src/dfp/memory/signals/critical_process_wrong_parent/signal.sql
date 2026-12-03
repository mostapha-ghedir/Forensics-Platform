WITH par AS (
  SELECT p.entity_id, p.pid, p.ppid, lower(p.name) AS lname, lower(pp.name) AS pname,
         p.image_path, p.cmdline
  FROM process p
  JOIN process pp ON pp.pid = p.ppid AND pp.create_time <= p.create_time
  QUALIFY row_number() OVER (PARTITION BY p.entity_id ORDER BY pp.create_time DESC) = 1
)
SELECT entity_id,
       lname || ' has parent ' || pname || ' (expected wininit.exe)' AS summary,
       json_object('process', lname, 'pid', pid, 'parent', pname) AS detail
FROM par
WHERE lname IN ('lsass.exe', 'services.exe', 'lsm.exe') AND pname <> 'wininit.exe'
