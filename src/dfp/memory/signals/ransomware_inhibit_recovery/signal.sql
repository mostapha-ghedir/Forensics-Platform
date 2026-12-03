-- Process executes commands that inhibit system recovery: shadow copy deletion,
-- recovery disabled, or backup catalog deletion. Common ransomware tactic.
-- Legitimate admin use is rare and typically from known admin tools.
SELECT p.entity_id AS entity_id,
       'inhibit recovery: ' || coalesce(p.cmdline, '') AS summary,
       json_object(
         'name', p.name,
         'pid', p.pid,
         'ppid', p.ppid,
         'cmdline', p.cmdline,
         'create_time', p.create_time
       ) AS detail
FROM process p
WHERE p.entity_id IS NOT NULL
  AND p.cmdline IS NOT NULL
  AND (
    lower(p.cmdline) LIKE '%vssadmin%delete%shadows%'
    OR lower(p.cmdline) LIKE '%wmic%shadowcopy%delete%'
    OR lower(p.cmdline) LIKE '%bcdedit%recoveryenabled%no%'
    OR lower(p.cmdline) LIKE '%wbadmin%delete%catalog%'
    OR lower(p.cmdline) LIKE '%shadowcopy%delete%'
  )
GROUP BY p.entity_id, p.name, p.pid, p.ppid, p.cmdline, p.create_time
