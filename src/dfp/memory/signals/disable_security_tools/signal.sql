SELECT p.entity_id AS entity_id,
       'disable security tools: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%net stop%'
    OR lower(p.cmdline) LIKE '%sc stop%'
  )
  AND (
    lower(p.cmdline) LIKE '%defender%'
    OR lower(p.cmdline) LIKE '%windefend%'
    OR lower(p.cmdline) LIKE '%av%'
    OR lower(p.cmdline) LIKE '%edr%'
    OR lower(p.cmdline) LIKE '%sentinel%'
    OR lower(p.cmdline) LIKE '%crowdstrike%'
    OR lower(p.cmdline) LIKE '%carbon black%'
    OR lower(p.cmdline) LIKE '%mcafee%'
    OR lower(p.cmdline) LIKE '%symantec%'
    OR lower(p.cmdline) LIKE '%trend micro%'
    OR lower(p.cmdline) LIKE '%windows defender%'
    OR lower(p.cmdline) LIKE '%msmpeng%'
    OR lower(p.cmdline) LIKE '%sense%'
    OR lower(p.cmdline) LIKE '%telemetry%'
  )
