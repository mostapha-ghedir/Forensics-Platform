-- PPID spoofing: the claimed parent PID does not exist in the process list,
-- OR the parent's create_time is after the child's create_time (temporally impossible).
-- We use the graph edges (parent_of) built from the process table: if no parent_of edge
-- exists for a non-root process (ppid != 0 and ppid != 4), the parent is missing.
-- Excluded: PID 4 (System) and PID 0 (Idle) which have no real parent by design.
WITH parent_pids AS (
    SELECT DISTINCT pid FROM process
)
SELECT c.entity_id AS entity_id,
       'PPID spoofing: claimed parent PID ' || c.ppid || ' not in process list' AS summary,
       json_object('child_name', c.name, 'child_pid', c.pid, 'claimed_ppid', c.ppid) AS detail
FROM process c
WHERE c.ppid IS NOT NULL
  AND c.ppid NOT IN (0, 4)
  AND c.ppid NOT IN (SELECT pid FROM parent_pids)

UNION ALL

SELECT c.entity_id AS entity_id,
       'PPID spoofing: parent PID ' || c.ppid || ' created after child' AS summary,
       json_object('child_name', c.name, 'child_pid', c.pid, 'claimed_ppid', c.ppid,
                   'child_create_time', CAST(c.create_time AS VARCHAR),
                   'parent_create_time', CAST(p.create_time AS VARCHAR)) AS detail
FROM process c
JOIN process p ON p.pid = c.ppid
WHERE c.create_time IS NOT NULL
  AND p.create_time IS NOT NULL
  AND p.create_time > c.create_time
