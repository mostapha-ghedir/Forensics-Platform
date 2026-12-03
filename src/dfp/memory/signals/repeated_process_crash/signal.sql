WITH w AS (
  SELECT try_cast(regexp_extract(cmdline, '-p\s+([0-9]+)', 1) AS INTEGER) AS tpid, create_time AS wt
  FROM process
  WHERE lower(name) = 'werfault.exe' AND cmdline IS NOT NULL AND regexp_matches(cmdline, '-p\s+[0-9]+')
),
t AS (
  SELECT p.entity_id, p.pid, lower(p.name) AS lname
  FROM w JOIN process p ON p.pid = w.tpid AND p.create_time <= w.wt
  QUALIFY row_number() OVER (PARTITION BY w.tpid, w.wt ORDER BY p.create_time DESC) = 1
),
c AS (SELECT *, count(*) OVER (PARTITION BY lname) AS n FROM t)
SELECT entity_id,
       lname || ' crashed (' || n || ' crash reports for this program)' AS summary,
       json_object('process', lname, 'pid', pid, 'crash_reports', n) AS detail
FROM c
WHERE n >= 2
