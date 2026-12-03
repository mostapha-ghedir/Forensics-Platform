WITH s AS (
  SELECT entity_id, pid, lower(name) AS lname,
         count(*) OVER (PARTITION BY lower(name)) AS n,
         row_number() OVER (PARTITION BY lower(name) ORDER BY create_time, pid) AS rn
  FROM process
  WHERE lower(name) IN ('lsass.exe', 'services.exe', 'wininit.exe', 'lsm.exe')
)
SELECT entity_id,
       'duplicate ' || lname || ' (instance ' || rn || ' of ' || n || ')' AS summary,
       json_object('process', lname, 'pid', pid, 'instances', n) AS detail
FROM s
WHERE n > 1 AND rn > 1
