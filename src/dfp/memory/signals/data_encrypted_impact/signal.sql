SELECT p.entity_id AS entity_id,
       'data encrypted for impact: ' || p.cmdline AS summary,
       json_object('cmdline', p.cmdline, 'pid', p.pid, 'image_path', p.image_path) AS detail
FROM process p
WHERE (
    lower(p.cmdline) LIKE '%cipher /e%'
    OR lower(p.cmdline) LIKE '%vssadmin delete shadows%'
    OR lower(p.cmdline) LIKE '%wbadmin delete%'
    OR lower(p.cmdline) LIKE '%bcdedit /set recoveryenabled no%'
    OR lower(p.cmdline) LIKE '%cryptowall%'
    OR lower(p.cmdline) LIKE '%locky%'
    OR lower(p.cmdline) LIKE '%cerber%'
    OR lower(p.cmdline) LIKE '%petya%'
    OR lower(p.cmdline) LIKE '%wannacry%'
  )
